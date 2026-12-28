import { useEffect, useMemo, useRef, useState } from "react";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { AnimatePresence, motion } from "motion/react";
import {
  AlertTriangle,
  AppWindow,
  ArrowUpDown,
  Check,
  CheckCircle2,
  CheckSquare,
  Database,
  FileClock,
  Flame,
  Folder,
  FolderOpen,
  Gamepad2,
  Link2,
  Loader2,
  PackageMinus,
  Radar,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Sparkles,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { cn } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage, TranslationKey } from "../lib/i18n";
import {
  localizeBackendBloatNote,
  localizeBackendFindingName,
  localizeBackendPublisher,
} from "../lib/localizeBackend";
import { backdropVariants, popVariants, SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  BatchUninstallProgress,
  ComponentDependencyInfo,
  InstalledProgram,
  ScanFinding,
  UninstallerCategory,
  UninstallerInventoryReport,
  UninstallExecutionResult,
} from "../types/forensics";
import { formatBytes, formatDuration, formatShortDate } from "../utils/format";
import { Button } from "./ui/Button";
import {
  InspectorEmptyState,
  InspectorPathBlock,
  InspectorPropertyList,
  InspectorPropertyRow,
  InspectorSection,
  InspectorShell,
} from "./ui/InspectorLayout";

type UninstallerTab = "all" | UninstallerCategory;
type UninstallerSort = "size" | "name" | "date";

const SORT_LABEL_KEYS: Record<UninstallerSort, TranslationKey> = {
  size: "sortLargest",
  name: "sortNameAZ",
  date: "sortNewest",
};

interface UninstallerViewProps {
  report: UninstallerInventoryReport | null;
  icons: Record<string, string>;
  dependencies: Record<string, ComponentDependencyInfo>;
  loading: boolean;
  uninstallingId: string | null;
  batchProgress: BatchUninstallProgress | null;
  scanningLeftoversId: string | null;
  cleaningLeftovers: boolean;
  sweepSession: {
    program: InstalledProgram;
    result: UninstallExecutionResult;
  } | null;
  inTauri: boolean;
  onRefresh: () => void;
  onRunSmartUninstall: (program: InstalledProgram, silentMode: boolean) => void;
  onRunBatchUninstall: (programs: InstalledProgram[]) => void;
  onScanLeftoversOnly: (program: InstalledProgram) => void;
  onCleanSweepLeftovers: (items: ScanFinding[]) => void;
  onCloseSweepSession: () => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
}

function isProgramUninstallable(program: InstalledProgram): boolean {
  return (
    program.source === "appx" ||
    program.source === "steam" ||
    Boolean(program.uninstallCommand || program.quietUninstallCommand)
  );
}

function getSourceLabel(
  program: InstalledProgram,
  lang: ResolvedLanguage,
): string {
  switch (program.source) {
    case "steam":
      return t(lang, "sourceSteam");
    case "epic":
      return t(lang, "sourceEpic");
    case "appx":
      return program.category === "windows_bloat"
        ? t(lang, "sourceAppxBloat")
        : t(lang, "sourceAppxStore");
    case "win32":
      return program.isWindowsInstaller
        ? t(lang, "sourceWin32Msi")
        : t(lang, "sourceWin32Desktop");
  }
}

function ProgramCategoryIcon({
  program,
  className,
}: {
  program: InstalledProgram;
  className?: string;
}) {
  if (program.category === "game") {
    return <Gamepad2 className={cn("size-4 text-ink-soft", className)} />;
  }
  if (program.bloatNote) {
    return <Sparkles className={cn("size-4 text-warning", className)} />;
  }
  return <AppWindow className={cn("size-4 text-ink-soft", className)} />;
}

function ProgramVisualIcon({
  program,
  iconUrl,
  size = "md",
}: {
  program: InstalledProgram;
  iconUrl?: string;
  size?: "sm" | "md";
}) {
  if (iconUrl) {
    return (
      <img
        src={iconUrl}
        alt=""
        draggable={false}
        className={cn(
          "object-contain select-none",
          size === "sm" ? "size-5 rounded-[3px]" : "size-7 rounded-[4px]",
        )}
      />
    );
  }
  return (
    <ProgramCategoryIcon
      program={program}
      className={size === "sm" ? "size-4 text-ink-muted" : "size-5 text-ink-muted"}
    />
  );
}

function ProgramInspector({
  program,
  iconUrl,
  dependency,
  defaultSilentMode,
  busyUninstall,
  busyScan,
  lang,
  onRunSmartUninstall,
  onScanLeftoversOnly,
  onOpenInExplorer,
  onJumpToProgram,
  onClose,
}: {
  program: InstalledProgram | null;
  iconUrl?: string;
  dependency?: ComponentDependencyInfo;
  defaultSilentMode: boolean;
  busyUninstall: boolean;
  busyScan: boolean;
  lang: ResolvedLanguage;
  onRunSmartUninstall: (program: InstalledProgram, silentMode: boolean) => void;
  onScanLeftoversOnly: (program: InstalledProgram) => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onJumpToProgram: (programId: string) => void;
  onClose: () => void;
}) {
  const [silentMode, setSilentMode] = useState(defaultSilentMode);
  const [elapsedSec, setElapsedSec] = useState(0);

  const supportsSilent = Boolean(
    program &&
      (program.quietUninstallCommand ||
        program.isWindowsInstaller ||
        program.source === "appx"),
  );

  useEffect(() => {
    setSilentMode(
      program?.source === "appx" || (defaultSilentMode && supportsSilent),
    );
  }, [program?.id, program?.source, defaultSilentMode, supportsSilent]);

  useEffect(() => {
    if (!busyUninstall && !busyScan) {
      setElapsedSec(0);
      return;
    }
    const started = Date.now();
    const timer = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - started) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [busyUninstall, busyScan]);

  if (!program) {
    return (
      <InspectorEmptyState
        icon={<PackageMinus className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "uninstallerInspectorEmpty")}
      />
    );
  }

  const busy = busyUninstall || busyScan;
  const canLaunchUninstaller =
    program.source === "appx" ||
    program.source === "steam" ||
    Boolean(program.uninstallCommand || program.quietUninstallCommand);

  return (
    <InspectorShell
      itemKey={program.id}
      icon={
        <ProgramVisualIcon program={program} iconUrl={iconUrl} size="sm" />
      }
      bareIcon
      title={program.name}
      closeLabel={t(lang, "uninstallerCloseInspector")}
      onClose={onClose}
      footer={
        <div className="flex flex-col gap-2">
          {canLaunchUninstaller ? (
            <Button
              variant="danger"
              size="md"
              disabled={busy}
              className="w-full"
              onClick={() => onRunSmartUninstall(program, silentMode)}
            >
              {busyUninstall ? (
                <>
                  <Loader2 className="size-4 animate-spin" />
                  <span>
                    {elapsedSec > 0
                      ? `${t(lang, "uninstalling")} (${elapsedSec}s)`
                      : t(lang, "uninstalling")}
                  </span>
                </>
              ) : (
                <>
                  <Trash2 className="size-4" />
                  <span>{t(lang, "uninstallAndSweep")}</span>
                </>
              )}
            </Button>
          ) : (
            <p className="text-center text-[11px] text-ink-muted">
              {t(lang, "epicUninstallHint")}
            </p>
          )}

          <Button
            variant="secondary"
            size="sm"
            disabled={busy}
            className="w-full"
            onClick={() => onScanLeftoversOnly(program)}
          >
            {busyScan ? (
              <>
                <Loader2 className="size-3.5 animate-spin" />
                <span>{t(lang, "scanningLeftovers")}</span>
              </>
            ) : (
              <>
                <Radar className="size-3.5" />
                <span>{t(lang, "scanLeftoversOnly")}</span>
              </>
            )}
          </Button>
        </div>
      }
    >
      {/* 1. Unified Properties */}
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          <InspectorPropertyRow
            label={t(lang, "inspectorType")}
            value={getSourceLabel(program, lang)}
          />
          <InspectorPropertyRow
            label={t(lang, "inspectorSize")}
            mono
            value={
              program.estimatedSizeBytes > 0 ? (
                formatBytes(program.estimatedSizeBytes)
              ) : program.needsSizeScan ? (
                <span className="inline-flex items-center gap-1.5 font-sans font-normal text-ink-muted">
                  <Loader2 className="size-3.5 animate-spin" />
                  <span>{t(lang, "uninstallerCalculating")}</span>
                </span>
              ) : (
                t(lang, "uninstallerUnknownSize")
              )
            }
          />
          {program.publisher && (
            <InspectorPropertyRow
              label={t(lang, "inspectorPublisher")}
              value={localizeBackendPublisher(lang, program.publisher)}
            />
          )}
          {program.version && (
            <InspectorPropertyRow
              label={t(lang, "versionLabel")}
              mono
              value={program.version}
            />
          )}
          {program.installDate && (
            <InspectorPropertyRow
              label={t(lang, "installedLabel")}
              value={formatShortDate(program.installDate, lang)}
            />
          )}
          {supportsSilent && program.source === "win32" && (
            <InspectorPropertyRow
              label={t(lang, "installerLabel")}
              value={
                program.isWindowsInstaller
                  ? t(lang, "msiSilentCapable")
                  : t(lang, "silentCapable")
              }
            />
          )}
        </InspectorPropertyList>

        {program.bloatNote && (
          <div className="mt-3 rounded-md bg-warning-soft/70 px-3 py-2 space-y-1">
            <div className="flex items-center gap-1.5 text-xs font-medium text-warning">
              <Sparkles className="size-3.5 shrink-0" />
              <span>{t(lang, "preinstalledWinApp")}</span>
            </div>
            <p className="text-xs leading-relaxed text-ink-soft">
              {localizeBackendBloatNote(lang, program.bloatNote)}
            </p>
          </div>
        )}
      </InspectorSection>

      {/* 2. Shared Component Dependency Detector (Anti-Cheats & Runtimes) */}
      {dependency && (
        <InspectorSection
          title={`${t(lang, "uninstallerDepSection")} · ${
            dependency.componentKind === "anti_cheat"
              ? t(lang, "uninstallerDepAntiCheatLabel")
              : t(lang, "uninstallerDepRuntimeLabel")
          }`}
        >
          {dependency.isOrphan ? (
            <div className="flex items-start gap-2 rounded-md bg-sunken px-3 py-2.5 text-xs leading-relaxed text-ink-soft">
              <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-success" />
              <span>{t(lang, "uninstallerDepOrphanNote")}</span>
            </div>
          ) : (
            <div className="space-y-2.5">
              <div className="flex items-start gap-2 rounded-md bg-warning-soft/70 px-3 py-2 text-xs leading-relaxed text-warning">
                {dependency.componentKind === "anti_cheat" ? (
                  <ShieldAlert className="mt-0.5 size-3.5 shrink-0" />
                ) : (
                  <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                )}
                <span>{t(lang, "uninstallerDepActiveNote")}</span>
              </div>

              <div className="max-h-52 overflow-y-auto divide-y divide-line rounded-md border border-line bg-sunken/50">
                {dependency.dependents.map((dep) => (
                  <button
                    key={dep.programId}
                    type="button"
                    onClick={() => onJumpToProgram(dep.programId)}
                    className="flex w-full items-start gap-2 px-2.5 py-2 text-left transition hover:bg-hover/60 cursor-pointer"
                  >
                    <Link2 className="mt-0.5 size-3.5 shrink-0 text-ink-muted" />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-xs font-medium text-ink">
                        {dep.name}
                      </div>
                      <div className="truncate font-mono text-[11px] text-ink-muted">
                        {dep.evidence}
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}
        </InspectorSection>
      )}

      {/* 3. Install Location */}
      {program.installLocation && (
        <InspectorSection
          title={t(lang, "installLocationLabel")}
          action={
            <button
              type="button"
              onClick={() => onOpenInExplorer(program.installLocation!, false)}
              className="inline-flex items-center gap-1 rounded-sm px-1.5 py-0.5 text-[11px] text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
            >
              <FolderOpen className="size-3" />
              <span>{t(lang, "explorerBtn")}</span>
            </button>
          }
        >
          <InspectorPathBlock path={program.installLocation} />
        </InspectorSection>
      )}

      {/* 3. Uninstall Options (when installer supports silent mode) */}
      {supportsSilent && program.source === "win32" && (
        <InspectorSection title={t(lang, "optionsSection")}>
          <button
            type="button"
            onClick={() => setSilentMode((v) => !v)}
            className="flex w-full items-center justify-between gap-3 rounded-md bg-sunken px-3 py-2.5 text-left transition hover:bg-hover cursor-pointer"
          >
            <div>
              <div className="text-xs font-medium text-ink">
                {t(lang, "silentModeTitle")}
              </div>
              <div className="text-[11px] text-ink-muted">
                {t(lang, "silentModeDesc")}
              </div>
            </div>
            {silentMode ? (
              <CheckSquare className="size-4 shrink-0 text-ink" />
            ) : (
              <Square className="size-4 shrink-0 text-ink-muted" />
            )}
          </button>
        </InspectorSection>
      )}
    </InspectorShell>
  );
}

export function UninstallerView({
  report,
  icons,
  dependencies,
  loading,
  uninstallingId,
  batchProgress,
  scanningLeftoversId,
  cleaningLeftovers,
  sweepSession,
  inTauri,
  onRefresh,
  onRunSmartUninstall,
  onRunBatchUninstall,
  onScanLeftoversOnly,
  onCleanSweepLeftovers,
  onCloseSweepSession,
  onOpenInExplorer,
}: UninstallerViewProps) {
  const [tab, setTab] = useState<UninstallerTab>("all");
  const [search, setSearch] = useState("");
  const [sortMode, setSortMode] = useState<UninstallerSort>("size");
  const [sortEpoch, setSortEpoch] = useState(0);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [isDragSelecting, setIsDragSelecting] = useState(false);
  const listDragModeRef = useRef<"select" | "deselect" | null>(null);
  const suppressListCheckboxClickRef = useRef(false);
  const [pendingConfirm, setPendingConfirm] = useState<{
    program: InstalledProgram;
    silentMode: boolean;
  } | null>(null);
  const [pendingBatchConfirm, setPendingBatchConfirm] = useState<
    InstalledProgram[] | null
  >(null);
  const globalSilentUninstall = useUiStore((s) => s.globalSilentUninstall);
  const confirmBeforeUninstall = useUiStore((s) => s.confirmBeforeUninstall);
  const language = useUiStore((s) => s.resolvedLanguage);
  const orderSnapshotRef = useRef<{
    key: string;
    rankById: Map<string, number>;
  }>({ key: "", rankById: new Map() });
  const lastReportKeyRef = useRef<string | null>(null);

  // Auto-select the first program ONCE when a fresh inventory loads, so clicking X
  // cleanly clears selection (`setActiveId(null)`) instead of snapping back to row 0.
  useEffect(() => {
    if (!report) {
      setActiveId(null);
      lastReportKeyRef.current = null;
      return;
    }
    if (lastReportKeyRef.current !== report.loadedAt) {
      lastReportKeyRef.current = report.loadedAt;
      setActiveId((prev) =>
        prev && report.programs.some((p) => p.id === prev)
          ? prev
          : (report.programs[0]?.id ?? null),
      );
    } else if (activeId && !report.programs.some((p) => p.id === activeId)) {
      setActiveId(null);
    }
    // Prune any removed programs from multi-selection automatically
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const valid = new Set(report.programs.map((p) => p.id));
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (valid.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [report, activeId]);

  const setProgramSelected = (id: string, selected: boolean) => {
    setSelectedIds((prev) => {
      const has = prev.has(id);
      if (has === selected) return prev;
      const next = new Set(prev);
      if (selected) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const toggleProgramSelected = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
        playSound("toggleOff");
      } else {
        next.add(id);
        playSound("toggleOn");
      }
      return next;
    });
  };

  const requestSmartUninstall = (
    program: InstalledProgram,
    silentMode: boolean,
  ) => {
    if (confirmBeforeUninstall) {
      playSound("open");
      setPendingConfirm({ program, silentMode });
      return;
    }
    onRunSmartUninstall(program, silentMode);
  };

  const requestBatchUninstall = (programs: InstalledProgram[]) => {
    if (programs.length === 0) return;
    if (programs.length === 1) {
      const solo = programs[0]!;
      const silent =
        solo.source === "appx" ||
        (globalSilentUninstall &&
          Boolean(solo.quietUninstallCommand || solo.isWindowsInstaller));
      requestSmartUninstall(solo, silent);
      return;
    }
    if (confirmBeforeUninstall) {
      playSound("open");
      setPendingBatchConfirm(programs);
      return;
    }
    setSelectedIds(new Set());
    onRunBatchUninstall(programs);
  };

  // Post-uninstall leftover modal selection state
  const [sweepSelected, setSweepSelected] = useState<Set<string>>(new Set());
  const dragModeRef = useRef<"select" | "deselect" | null>(null);

  // Auto-select safe junk (leaving Saves & Configs unchecked for safety) whenever a new sweep arrives
  useEffect(() => {
    if (!sweepSession) {
      setSweepSelected(new Set());
      return;
    }
    const defaultIds = sweepSession.result.leftovers
      .filter((f) => f.category !== "saves")
      .map((f) => f.id);
    setSweepSelected(new Set(defaultIds));
  }, [sweepSession]);

  useEffect(() => {
    const clearDrag = () => {
      dragModeRef.current = null;
      if (listDragModeRef.current) {
        listDragModeRef.current = null;
        setIsDragSelecting(false);
      }
    };
    window.addEventListener("pointerup", clearDrag);
    window.addEventListener("blur", clearDrag);
    return () => {
      window.removeEventListener("pointerup", clearDrag);
      window.removeEventListener("blur", clearDrag);
    };
  }, []);

  const filteredPrograms = useMemo(() => {
    if (!report) return [];
    const q = search.trim().toLowerCase();
    const list = report.programs.filter((p) => {
      if (tab !== "all" && p.category !== tab) return false;
      if (q) {
        const hay = `${p.name} ${p.publisher ?? ""} ${p.installLocation ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    // Lock row order for a given inventory load + tab + sort choice so streaming background
    // size updates swap each row's Spinner -> GB cleanly in place without rows jumping around.
    const snapshotKey = `${report.loadedAt}|${tab}|${sortMode}|${sortEpoch}`;
    if (orderSnapshotRef.current.key !== snapshotKey) {
      const fullTabSorted = report.programs
        .filter((p) => tab === "all" || p.category === tab)
        .sort((a, b) => {
          if (sortMode === "name") return a.name.localeCompare(b.name);
          if (sortMode === "date") {
            return (b.installDate ?? "").localeCompare(a.installDate ?? "");
          }
          return (
            b.estimatedSizeBytes - a.estimatedSizeBytes ||
            a.name.localeCompare(b.name)
          );
        });
      const rankById = new Map<string, number>();
      fullTabSorted.forEach((p, idx) => rankById.set(p.id, idx));
      orderSnapshotRef.current = { key: snapshotKey, rankById };
    }

    const { rankById } = orderSnapshotRef.current;
    return [...list].sort((a, b) => {
      const ra = rankById.get(a.id) ?? Number.MAX_SAFE_INTEGER;
      const rb = rankById.get(b.id) ?? Number.MAX_SAFE_INTEGER;
      return ra - rb || a.name.localeCompare(b.name);
    });
  }, [report, tab, search, sortMode, sortEpoch]);

  const activeProgram = useMemo(
    () =>
      activeId ? (report?.programs.find((p) => p.id === activeId) ?? null) : null,
    [report, activeId],
  );

  const selectedPrograms = useMemo(() => {
    if (!report || selectedIds.size === 0) return [];
    return report.programs.filter(
      (p) => selectedIds.has(p.id) && isProgramUninstallable(p),
    );
  }, [report, selectedIds]);

  const selectedTotalBytes = useMemo(
    () => selectedPrograms.reduce((acc, p) => acc + p.estimatedSizeBytes, 0),
    [selectedPrograms],
  );

  // Ctrl+A selects all visible uninstallable programs; Escape closes active modals
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (pendingConfirm) {
          e.preventDefault();
          setPendingConfirm(null);
          return;
        }
        if (pendingBatchConfirm) {
          e.preventDefault();
          setPendingBatchConfirm(null);
          return;
        }
        if (sweepSession && !cleaningLeftovers) {
          e.preventDefault();
          onCloseSweepSession();
          return;
        }
      }
      if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== "a") return;
      const el = document.activeElement as HTMLElement | null;
      if (
        el &&
        (el.tagName === "INPUT" ||
          el.tagName === "TEXTAREA" ||
          el.isContentEditable)
      ) {
        return;
      }
      if (sweepSession || pendingConfirm || pendingBatchConfirm) return;
      const eligible = filteredPrograms.filter(isProgramUninstallable);
      if (eligible.length === 0) return;
      e.preventDefault();
      playSound("select");
      setSelectedIds(new Set(eligible.map((p) => p.id)));
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    filteredPrograms,
    sweepSession,
    cleaningLeftovers,
    onCloseSweepSession,
    pendingConfirm,
    pendingBatchConfirm,
  ]);

  const tabs: { id: UninstallerTab; label: string; count: number }[] = report
    ? [
        { id: "all", label: t(language, "uninstallerTabAll"), count: report.totalPrograms },
        { id: "app", label: t(language, "uninstallerTabApps"), count: report.appsCount },
        { id: "game", label: t(language, "uninstallerTabGames"), count: report.gamesCount },
        {
          id: "windows_bloat",
          label: t(language, "uninstallerTabBloat"),
          count: report.bloatCount,
        },
      ]
    : [];

  const sweepSelectedStats = useMemo(() => {
    if (!sweepSession) return { count: 0, bytes: 0 };
    let count = 0;
    let bytes = 0;
    for (const f of sweepSession.result.leftovers) {
      if (sweepSelected.has(f.id)) {
        count += 1;
        bytes += f.sizeBytes;
      }
    }
    return { count, bytes };
  }, [sweepSession, sweepSelected]);

  const setSweepItemSelected = (id: string, selected: boolean) => {
    setSweepSelected((prev) => {
      const has = prev.has(id);
      if (has === selected) return prev;
      const next = new Set(prev);
      if (selected) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Compact Metrics & Refresh Strip */}
      <section className="shrink-0 border-b border-line px-4 py-3.5 md:px-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="grid grid-cols-2 gap-x-6 gap-y-2 sm:flex sm:items-center sm:gap-7">
            <div>
              <div className="text-xs text-ink-muted">
                {t(language, "uninstallerMetricInstalled")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.totalPrograms : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(language, "uninstallerMetricSize")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? formatBytes(report.totalSizeBytes) : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(language, "uninstallerMetricGames")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.gamesCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(language, "uninstallerMetricBloat")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.bloatCount : "—"}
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
              size="md"
              onClick={onRefresh}
              disabled={loading || Boolean(batchProgress)}
            >
              <RefreshCw className={cn("size-4", loading && "animate-spin")} />
              <span>
                {loading
                  ? t(language, "uninstallerLoading")
                  : t(language, "refresh")}
              </span>
            </Button>
          </div>
        </div>

        {/* Live Batch Uninstall Progress Bar */}
        <AnimatePresence>
          {batchProgress && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              transition={SPRINGS.smooth}
              className="overflow-hidden"
            >
              <div className="mt-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="flex items-center gap-2 truncate text-ink-soft">
                    <Loader2 className="size-3.5 shrink-0 animate-spin text-ink-muted" />
                    <span className="truncate">
                      {t(language, "uninstallerBatchProgressPrefix")}{" "}
                      {batchProgress.currentIndex}{" "}
                      {t(language, "uninstallerBatchOf")}{" "}
                      {batchProgress.totalCount}:{" "}
                      <strong className="font-medium text-ink">
                        {batchProgress.currentProgramName}
                      </strong>
                    </span>
                  </span>
                  <span className="shrink-0 font-mono text-ink tabular-nums">
                    {Math.round(
                      (batchProgress.currentIndex /
                        Math.max(1, batchProgress.totalCount)) *
                        100,
                    )}
                    %
                  </span>
                </div>
                <div className="h-1 w-full overflow-hidden rounded-full bg-sunken">
                  <div
                    data-essential-motion
                    className="h-full w-full origin-left rounded-full bg-accent transition-transform duration-200 ease-out"
                    style={{
                      transform: `scaleX(${batchProgress.currentIndex / Math.max(1, batchProgress.totalCount)})`,
                    }}
                  />
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </section>

      {/* Body */}
      {!report ? (
        <div className="flex min-h-0 flex-1 items-center justify-center p-6">
          <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
            <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink">
              {loading ? (
                <Loader2 className="size-5 animate-spin" />
              ) : (
                <PackageMinus className="size-5" />
              )}
            </div>
            <h2 className="mt-4 text-sm font-semibold text-ink">
              {loading
                ? t(language, "uninstallerIndexing")
                : t(language, "uninstallerTitle")}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
              {t(language, "uninstallerEmptyDesc")}
            </p>
            {!inTauri && !loading && (
              <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                {t(language, "browserPreviewUninstall")}
              </p>
            )}
          </div>
        </div>
      ) : (
        <>
          {/* Horizontal Category Tabs */}
          <div
            role="tablist"
            aria-label="Installed software categories"
            className="flex shrink-0 items-center gap-0.5 sm:gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden border-b border-line bg-sunken/50 px-3 sm:px-4 md:px-5"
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
                    "relative inline-flex h-10 shrink-0 items-center gap-1.5 sm:gap-2 px-2 sm:px-3 text-xs font-medium transition cursor-pointer",
                    active ? "text-ink" : "text-ink-muted hover:text-ink-soft",
                  )}
                >
                  <span>{t.label}</span>
                  <span className="rounded-full bg-raised px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted tabular-nums">
                    {t.count}
                  </span>
                  {active && (
                    <motion.span
                      layoutId="akn-uninstaller-tab"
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
                placeholder={t(language, "uninstallerSearchPlaceholder")}
                aria-label={t(language, "uninstallerFilterAria")}
                className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
              />
            </div>

            <DropdownMenu.Root>
              <DropdownMenu.Trigger asChild>
                <Button
                  variant="secondary"
                  size="sm"
                  aria-label={t(language, "uninstallerSortAria")}
                >
                  <ArrowUpDown className="size-3.5 text-ink-muted" />
                  <span className="hidden sm:inline">
                    {t(language, SORT_LABEL_KEYS[sortMode])}
                  </span>
                </Button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  align="end"
                  sideOffset={6}
                  className="z-50 min-w-44 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                >
                  {(["size", "name", "date"] as const).map((mode) => (
                    <DropdownMenu.Item
                      key={mode}
                      onSelect={() => {
                        playSound("tick");
                        setSortMode(mode);
                        setSortEpoch((e) => e + 1);
                      }}
                      className="flex h-8 items-center justify-between gap-4 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                    >
                      <span>{t(language, SORT_LABEL_KEYS[mode])}</span>
                      {sortMode === mode && <Check className="size-4 text-ink" />}
                    </DropdownMenu.Item>
                  ))}
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>

            {selectedPrograms.length > 0 && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  playSound("tap");
                  setSelectedIds(new Set());
                }}
              >
                {t(language, "clearLabel")} ({selectedPrograms.length})
              </Button>
            )}
          </div>

          {/* Split View: Scrollable Program List + Desktop Bento Inspector */}
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <div className="relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
              <div
                className={cn(
                  "min-h-0 flex-1 overflow-y-auto divide-y divide-line",
                  selectedPrograms.length > 0 && "pb-20",
                  isDragSelecting && "select-none",
                )}
              >
                {filteredPrograms.length === 0 ? (
                  <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                    <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                      <Search className="size-5" />
                    </div>
                    <h3 className="mt-3 text-sm font-semibold text-ink">
                      {t(language, "uninstallerNoMatchTitle")}
                    </h3>
                    <p className="mt-1 text-xs text-ink-muted">
                      {t(language, "uninstallerNoMatchDesc")}
                    </p>
                  </div>
                ) : (
                  filteredPrograms.map((prog) => {
                    const isActive = activeId === prog.id;
                    const canBatch = isProgramUninstallable(prog);
                    const isChecked = canBatch && selectedIds.has(prog.id);
                    const dep = dependencies[prog.id];
                    const metaParts = [
                      prog.publisher
                        ? localizeBackendPublisher(language, prog.publisher)
                        : null,
                      prog.version ? `v${prog.version}` : null,
                    ].filter(Boolean);

                    return (
                      <div
                        key={prog.id}
                        onPointerEnter={() => {
                          if (listDragModeRef.current && canBatch) {
                            setProgramSelected(
                              prog.id,
                              listDragModeRef.current === "select",
                            );
                          }
                        }}
                        onClick={() => {
                          if (listDragModeRef.current) return;
                          playSound("tick");
                          setActiveId(prog.id);
                        }}
                        className={cn(
                          "flex items-center gap-3 px-4 py-2.5 transition-colors duration-100 cursor-pointer md:px-5",
                          isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                        )}
                      >
                        <button
                          type="button"
                          disabled={!canBatch || Boolean(batchProgress)}
                          onPointerDown={(e) => {
                            if (e.button !== 0 || !canBatch || batchProgress)
                              return;
                            e.stopPropagation();
                            e.preventDefault();
                            const mode = isChecked ? "deselect" : "select";
                            listDragModeRef.current = mode;
                            suppressListCheckboxClickRef.current = true;
                            setIsDragSelecting(true);
                            setProgramSelected(prog.id, mode === "select");
                          }}
                          onClick={(e) => {
                            e.stopPropagation();
                            if (!canBatch || batchProgress) return;
                            if (suppressListCheckboxClickRef.current) {
                              suppressListCheckboxClickRef.current = false;
                              return;
                            }
                            toggleProgramSelected(prog.id);
                          }}
                          aria-label={`Select ${prog.name}`}
                          aria-pressed={isChecked}
                          className={cn(
                            "shrink-0 transition",
                            canBatch
                              ? "text-ink-muted hover:text-ink cursor-pointer"
                              : "text-ink-muted/25 cursor-not-allowed",
                          )}
                        >
                          {isChecked ? (
                            <CheckSquare className="size-4 text-ink" />
                          ) : (
                            <Square className="size-4" />
                          )}
                        </button>

                        <div className="flex size-7 shrink-0 items-center justify-center">
                          <ProgramVisualIcon
                            program={prog}
                            iconUrl={icons[prog.id]}
                            size="md"
                          />
                        </div>

                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate text-sm font-medium text-ink">
                              {prog.name}
                            </span>
                            {dep &&
                              (dep.isOrphan ? (
                                <span className="inline-flex h-5 shrink-0 items-center rounded-full bg-warning-soft px-2 text-[11px] font-medium text-warning">
                                  {t(language, "uninstallerDepUnusedBadge")}
                                </span>
                              ) : (
                                <span className="inline-flex h-5 shrink-0 items-center gap-1 rounded-full bg-chip px-2 text-[11px] text-ink-soft tabular-nums">
                                  <Link2 className="size-3 text-ink-muted" />
                                  <span>
                                    {t(language, "uninstallerDepUsedByPrefix")}{" "}
                                    {dep.dependents.length}
                                  </span>
                                </span>
                              ))}
                            {prog.bloatNote && (
                              <span className="inline-flex h-5 shrink-0 items-center rounded-full bg-warning-soft px-2 text-[11px] font-medium text-warning">
                                {t(language, "uninstallerBloatBadge")}
                              </span>
                            )}
                            {prog.source === "steam" && (
                              <span className="hidden sm:inline-flex h-5 shrink-0 items-center rounded-full bg-chip px-2 text-[11px] text-ink-soft">
                                Steam
                              </span>
                            )}
                            {prog.source === "epic" && (
                              <span className="hidden sm:inline-flex h-5 shrink-0 items-center rounded-full bg-chip px-2 text-[11px] text-ink-soft">
                                Epic
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 truncate text-xs text-ink-muted">
                            {metaParts.length > 0
                              ? metaParts.join(" · ")
                              : getSourceLabel(prog, language)}
                          </div>
                        </div>

                        <div className="shrink-0 font-mono text-xs font-medium tabular-nums text-ink-soft">
                          {prog.estimatedSizeBytes > 0 ? (
                            formatBytes(prog.estimatedSizeBytes)
                          ) : prog.needsSizeScan ? (
                            <span
                              className="inline-flex items-center justify-end text-ink-muted"
                              aria-label={t(language, "uninstallerCalculating")}
                              title={t(language, "uninstallerCalculatingTitle")}
                            >
                              <Loader2 className="size-3.5 animate-spin" />
                            </span>
                          ) : (
                            "—"
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Floating Batch Selection Dock (confined inside left pane, never overlaps inspector) */}
              <AnimatePresence>
                {selectedPrograms.length > 0 && !batchProgress && (
                  <motion.div
                    initial={{ opacity: 0, y: 12 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: 12 }}
                    transition={SPRINGS.snappy}
                    className="pointer-events-auto absolute bottom-4 left-1/2 z-30 flex -translate-x-1/2 items-center gap-3 rounded-lg border border-line-strong bg-raised px-3.5 py-2 shadow-[var(--shadow-pop)]"
                  >
                    <div className="text-xs text-ink-soft whitespace-nowrap tabular-nums">
                      <strong className="font-semibold text-ink">
                        {selectedPrograms.length}
                      </strong>{" "}
                      {selectedPrograms.length === 1
                        ? t(language, "itemSingular")
                        : t(language, "itemPlural")}{" "}
                      {t(language, "selectedSuffix")}
                      {selectedTotalBytes > 0 && (
                        <span className="ml-1.5 font-mono text-ink-muted">
                          · {formatBytes(selectedTotalBytes)}
                        </span>
                      )}
                    </div>
                    <Button
                      variant="danger"
                      size="sm"
                      disabled={Boolean(uninstallingId || scanningLeftoversId)}
                      onClick={() => requestBatchUninstall(selectedPrograms)}
                    >
                      <Trash2 className="size-3.5" />
                      <span>{t(language, "uninstallerUninstallSelected")}</span>
                    </Button>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            {/* Desktop Bento Inspector (>= 1024px) */}
            <div className="hidden lg:flex h-full min-h-0 w-[360px] shrink-0 border-l border-line overflow-hidden">
              <ProgramInspector
                program={activeProgram}
                iconUrl={activeProgram ? icons[activeProgram.id] : undefined}
                dependency={
                  activeProgram ? dependencies[activeProgram.id] : undefined
                }
                defaultSilentMode={globalSilentUninstall}
                busyUninstall={
                  uninstallingId === activeProgram?.id || Boolean(batchProgress)
                }
                busyScan={scanningLeftoversId === activeProgram?.id}
                lang={language}
                onRunSmartUninstall={requestSmartUninstall}
                onScanLeftoversOnly={onScanLeftoversOnly}
                onOpenInExplorer={onOpenInExplorer}
                onJumpToProgram={(targetId) => {
                  playSound("select");
                  setTab("all");
                  setSearch("");
                  setActiveId(targetId);
                }}
                onClose={() => setActiveId(null)}
              />
            </div>
          </div>

          {/* Mobile Slide-Over Inspector (< 1024px) */}
          <AnimatePresence>
            {activeId && activeProgram && (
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
                  <ProgramInspector
                    program={activeProgram}
                    iconUrl={icons[activeProgram.id]}
                    dependency={dependencies[activeProgram.id]}
                    defaultSilentMode={globalSilentUninstall}
                    busyUninstall={
                      uninstallingId === activeProgram.id ||
                      Boolean(batchProgress)
                    }
                    busyScan={scanningLeftoversId === activeProgram.id}
                    lang={language}
                    onRunSmartUninstall={requestSmartUninstall}
                    onScanLeftoversOnly={onScanLeftoversOnly}
                    onOpenInExplorer={onOpenInExplorer}
                    onJumpToProgram={(targetId) => {
                      playSound("select");
                      setTab("all");
                      setSearch("");
                      setActiveId(targetId);
                    }}
                    onClose={() => setActiveId(null)}
                  />
                </motion.div>
              </div>
            )}
          </AnimatePresence>
        </>
      )}

      {/* Batch Uninstall Confirmation Modal */}
      <AnimatePresence>
        {pendingBatchConfirm && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <motion.div
              variants={backdropVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              onClick={() => setPendingBatchConfirm(null)}
              className="fixed inset-0 bg-overlay"
            />
            <motion.div
              variants={popVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              role="dialog"
              aria-modal="true"
              aria-label={t(language, "uninstallerBatchConfirmTitle")}
              className="relative z-10 w-full max-w-md overflow-hidden rounded-lg border border-line-strong bg-panel p-5 shadow-[var(--shadow-pop)]"
            >
              <h2 className="text-sm font-semibold text-ink">
                {t(language, "uninstallerBatchConfirmTitle")} (
                {pendingBatchConfirm.length})
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-ink-muted">
                {t(language, "uninstallerBatchConfirmBody")}
              </p>

              <div className="mt-3 max-h-48 overflow-y-auto divide-y divide-line rounded-md border border-line bg-sunken/50">
                {pendingBatchConfirm.map((p) => (
                  <div
                    key={p.id}
                    className="flex items-center justify-between gap-2.5 px-3 py-2 text-xs"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <ProgramVisualIcon
                        program={p}
                        iconUrl={icons[p.id]}
                        size="sm"
                      />
                      <span className="truncate font-medium text-ink">
                        {p.name}
                      </span>
                    </div>
                    {p.estimatedSizeBytes > 0 && (
                      <span className="shrink-0 font-mono text-[11px] text-ink-muted tabular-nums">
                        {formatBytes(p.estimatedSizeBytes)}
                      </span>
                    )}
                  </div>
                ))}
              </div>

              <div className="mt-4 flex items-center justify-end gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setPendingBatchConfirm(null)}
                >
                  {t(language, "cancel")}
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => {
                    const targets = pendingBatchConfirm;
                    setPendingBatchConfirm(null);
                    setSelectedIds(new Set());
                    onRunBatchUninstall(targets);
                  }}
                >
                  <Trash2 className="size-3.5" />
                  <span>
                    {t(language, "uninstallerUninstallSelected")} (
                    {pendingBatchConfirm.length})
                  </span>
                </Button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Optional Uninstall Confirmation Modal */}
      <AnimatePresence>
        {pendingConfirm && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <motion.div
              variants={backdropVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              onClick={() => setPendingConfirm(null)}
              className="fixed inset-0 bg-overlay"
            />
            <motion.div
              variants={popVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              role="dialog"
              aria-modal="true"
              aria-label={`${t(language, "uninstallConfirmTitle")} ${pendingConfirm.program.name}`}
              className="relative z-10 w-full max-w-sm overflow-hidden rounded-lg border border-line-strong bg-panel p-5 shadow-[var(--shadow-pop)]"
            >
              <div className="flex items-start gap-3">
                <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center">
                  <ProgramVisualIcon
                    program={pendingConfirm.program}
                    iconUrl={icons[pendingConfirm.program.id]}
                    size="md"
                  />
                </div>
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-ink break-words">
                    {t(language, "uninstallConfirmTitle")}{" "}
                    {pendingConfirm.program.name}?
                  </h2>
                  <p className="mt-1 text-xs leading-relaxed text-ink-muted">
                    {t(language, "uninstallConfirmBody")}
                  </p>
                </div>
              </div>
              <div className="mt-4 flex items-center justify-end gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setPendingConfirm(null)}
                >
                  {t(language, "cancel")}
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => {
                    const target = pendingConfirm;
                    setPendingConfirm(null);
                    onRunSmartUninstall(target.program, target.silentMode);
                  }}
                >
                  <Trash2 className="size-3.5" />
                  <span>{t(language, "uninstallNow")}</span>
                </Button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Post-Uninstall Forensic Leftover Review Modal */}
      <AnimatePresence>
        {sweepSession && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <motion.div
              variants={backdropVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              onClick={() => !cleaningLeftovers && onCloseSweepSession()}
              className="fixed inset-0 bg-overlay"
            />
            <motion.div
              variants={popVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              role="dialog"
              aria-modal="true"
              aria-label="Post-uninstall leftover sweep"
              className="relative z-10 flex max-h-[82vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-line-strong bg-panel shadow-[var(--shadow-pop)]"
            >
              {/* Modal Header */}
              <div className="flex items-center justify-between gap-3 border-b border-line px-5 py-3.5">
                <div className="flex min-w-0 items-center gap-2.5">
                  <ProgramVisualIcon
                    program={sweepSession.program}
                    iconUrl={icons[sweepSession.program.id]}
                    size="sm"
                  />
                  <h2 className="truncate text-sm font-semibold text-ink">
                    {sweepSession.program.name}
                  </h2>
                </div>
                <button
                  type="button"
                  disabled={cleaningLeftovers}
                  onClick={onCloseSweepSession}
                  aria-label={t(language, "sweepCloseAria")}
                  className="flex size-7 shrink-0 items-center justify-center rounded-sm text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
                >
                  <X className="size-4" />
                </button>
              </div>

              {/* Leftover List */}
              {sweepSession.result.leftovers.length === 0 ? (
                <div className="flex flex-col items-center justify-center px-6 py-9 text-center">
                  <div
                    className={cn(
                      "flex size-10 items-center justify-center rounded-full",
                      sweepSession.result.stillRegistered
                        ? "border border-line bg-sunken text-ink-soft"
                        : "bg-success-soft text-success",
                    )}
                  >
                    {sweepSession.result.stillRegistered ? (
                      <Radar className="size-5" />
                    ) : (
                      <CheckCircle2 className="size-5" />
                    )}
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-ink">
                    {sweepSession.result.stillRegistered
                      ? t(language, "sweepSteamTitle")
                      : t(language, "sweepAllCleanedTitle")}
                  </h3>
                  <p className="mt-1 max-w-xs text-xs text-ink-muted">
                    {sweepSession.result.stillRegistered
                      ? t(language, "sweepSteamDesc")
                      : t(language, "sweepAllCleanedDesc")}
                  </p>
                </div>
              ) : (
                <>
                  <div className="flex items-center justify-between gap-2 border-b border-line bg-sunken/50 px-5 py-2 text-xs">
                    <span className="text-ink-muted tabular-nums">
                      {sweepSession.result.leftovers.length}{" "}
                      {t(language, "sweepLeftoversCount")} ·{" "}
                      {formatBytes(sweepSession.result.totalLeftoverBytes)}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        const allSelected =
                          sweepSelected.size ===
                          sweepSession.result.leftovers.length;
                        setSweepSelected(
                          allSelected
                            ? new Set()
                            : new Set(
                                sweepSession.result.leftovers.map((f) => f.id),
                              ),
                        );
                      }}
                      className="text-xs text-ink-soft hover:text-ink cursor-pointer"
                    >
                      {sweepSelected.size ===
                      sweepSession.result.leftovers.length
                        ? t(language, "deselectAll")
                        : t(language, "selectAll")}
                    </button>
                  </div>

                  <div className="flex-1 overflow-y-auto divide-y divide-line">
                    {sweepSession.result.leftovers.map((item) => {
                      const checked = sweepSelected.has(item.id);
                      const isFs =
                        item.category === "folder" ||
                        item.category === "saves" ||
                        item.category === "temp";
                      return (
                        <div
                          key={item.id}
                          onPointerEnter={() => {
                            if (dragModeRef.current) {
                              setSweepItemSelected(
                                item.id,
                                dragModeRef.current === "select",
                              );
                            }
                          }}
                          className="flex items-center gap-3 px-5 py-2.5 hover:bg-hover/40 select-none"
                        >
                          <button
                            type="button"
                            onPointerDown={(e) => {
                              if (e.button !== 0) return;
                              e.preventDefault();
                              const mode = checked ? "deselect" : "select";
                              dragModeRef.current = mode;
                              setSweepItemSelected(item.id, mode === "select");
                            }}
                            aria-label={`Select ${item.name}`}
                            aria-pressed={checked}
                            className="shrink-0 text-ink-muted hover:text-ink cursor-pointer"
                          >
                            {checked ? (
                              <CheckSquare className="size-4 text-ink" />
                            ) : (
                              <Square className="size-4" />
                            )}
                          </button>

                          <div className="flex size-7 shrink-0 items-center justify-center rounded-sm border border-line bg-sunken">
                            {item.category === "folder" && (
                              <Folder className="size-3.5 text-ink-soft" />
                            )}
                            {item.category === "saves" && (
                              <Save className="size-3.5 text-warning" />
                            )}
                            {item.category === "temp" && (
                              <FileClock className="size-3.5 text-ink-soft" />
                            )}
                            {item.category === "registry" && (
                              <Database className="size-3.5 text-ink-soft" />
                            )}
                            {item.category === "firewall" && (
                              <Flame className="size-3.5 text-ink-soft" />
                            )}
                          </div>

                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span className="truncate text-xs font-medium text-ink">
                                {localizeBackendFindingName(language, item.name)}
                              </span>
                              {item.category === "saves" && (
                                <span className="rounded-full bg-warning-soft px-1.5 py-0.5 text-[10px] font-medium text-warning">
                                  {t(language, "catSavesConfigs")}
                                </span>
                              )}
                            </div>
                            <div className="truncate font-mono text-[11px] text-ink-muted">
                              {item.path}
                            </div>
                          </div>

                          {item.sizeBytes > 0 && (
                            <span className="shrink-0 font-mono text-xs tabular-nums text-ink-soft">
                              {formatBytes(item.sizeBytes)}
                            </span>
                          )}

                          {isFs && (
                            <button
                              type="button"
                              onClick={() =>
                                onOpenInExplorer(
                                  item.path,
                                  item.category === "temp",
                                )
                              }
                              aria-label={`Open ${item.name} in Explorer`}
                              className="rounded-sm p-1 text-ink-muted hover:bg-hover hover:text-ink cursor-pointer"
                            >
                              <FolderOpen className="size-3.5" />
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </>
              )}

              {/* Modal Footer */}
              <div className="flex items-center justify-between gap-2 border-t border-line bg-sunken/60 px-5 py-3">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={
                    cleaningLeftovers ||
                    scanningLeftoversId === sweepSession.program.id
                  }
                  onClick={() => onScanLeftoversOnly(sweepSession.program)}
                >
                  {scanningLeftoversId === sweepSession.program.id ? (
                    <>
                      <Loader2 className="size-3.5 animate-spin" />
                      <span>{t(language, "scanning")}</span>
                    </>
                  ) : (
                    <>
                      <RefreshCw className="size-3.5" />
                      <span>{t(language, "sweepScanAgain")}</span>
                    </>
                  )}
                </Button>

                {sweepSession.result.leftovers.length > 0 && (
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={
                      cleaningLeftovers || sweepSelectedStats.count === 0
                    }
                    onClick={() => {
                      const chosen = sweepSession.result.leftovers.filter((f) =>
                        sweepSelected.has(f.id),
                      );
                      onCleanSweepLeftovers(chosen);
                    }}
                  >
                    {cleaningLeftovers ? (
                      <>
                        <Loader2 className="size-3.5 animate-spin" />
                        <span>{t(language, "cleaning")}</span>
                      </>
                    ) : (
                      <>
                        <Trash2 className="size-3.5" />
                        <span>
                          {t(language, "sweepCleanBtn")} (
                          {sweepSelectedStats.count}
                          {sweepSelectedStats.bytes > 0
                            ? ` · ${formatBytes(sweepSelectedStats.bytes)}`
                            : ""}
                          )
                        </span>
                      </>
                    )}
                  </Button>
                )}
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
