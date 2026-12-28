import { useEffect, useMemo, useRef, useState } from "react";
import * as ContextMenu from "@radix-ui/react-context-menu";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { motion } from "motion/react";
import {
  ArrowUpCircle,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  FolderOpen,
  Gamepad2,
  Info,
  Loader2,
  Lock,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { cn, useSavedFlash } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage } from "../lib/i18n";
import { SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  GameUpscalerDll,
  UpscalerCatalogEntry,
  UpscalerGame,
  UpscalerKind,
  UpscalerReport,
} from "../types/forensics";
import { formatBytes, formatDuration } from "../utils/format";
import { Button } from "./ui/Button";
import {
  InspectorEmptyState,
  InspectorPathBlock,
  InspectorPropertyList,
  InspectorPropertyRow,
  InspectorSection,
  InspectorShell,
} from "./ui/InspectorLayout";

type UpscalerTab = "all" | "updates" | "swapped" | "protected";

interface UpscalerViewProps {
  report: UpscalerReport | null;
  loading: boolean;
  busyDllPath: string | null;
  inTauri: boolean;
  onRefresh: (forceManifest?: boolean) => void;
  onSwapDll: (dllPath: string, targetVersion?: string) => void;
  onRevertDll: (dllPath: string) => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onCopyPath: (path: string) => void;
}

function kindFullName(lang: ResolvedLanguage, kind: UpscalerKind): string {
  switch (kind) {
    case "dlss":
      return "DLSS Super Resolution";
    case "dlss_g":
      return lang === "es"
        ? "DLSS Generación de Fotogramas"
        : "DLSS Frame Generation";
    case "dlss_d":
      return lang === "es"
        ? "DLSS Reconstrucción de Rayos"
        : "DLSS Ray Reconstruction";
    case "xess":
      return "Intel XeSS";
  }
}

function kindShortBadge(kind: UpscalerKind): string {
  switch (kind) {
    case "dlss":
      return "DLSS";
    case "dlss_g":
      return "DLSS-G";
    case "dlss_d":
      return "DLSS-D";
    case "xess":
      return "XeSS";
  }
}

function localizeGpuNote(lang: ResolvedLanguage, note: string | null): string | null {
  if (!note) return null;
  if (lang === "en") return note;
  if (note.includes("RTX 40 / 50")) {
    return "DLSS Frame Generation requiere una GPU NVIDIA RTX serie 40 o 50.";
  }
  if (note.includes("NVIDIA RTX GPU")) {
    return "Requiere una GPU NVIDIA RTX.";
  }
  return note;
}

function UpscalerInspector({
  game,
  catalog,
  busyDllPath,
  lang,
  onSwapDll,
  onRevertDll,
  onOpenInExplorer,
  onCopyPath,
  onClose,
}: {
  game: UpscalerGame | null;
  catalog: UpscalerCatalogEntry[];
  busyDllPath: string | null;
  lang: ResolvedLanguage;
  onSwapDll: (dllPath: string, targetVersion?: string) => void;
  onRevertDll: (dllPath: string) => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onCopyPath: (path: string) => void;
  onClose: () => void;
}) {
  const copyFlash = useSavedFlash(1500);

  if (!game) {
    return (
      <InspectorEmptyState
        icon={<Sparkles className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "upscalerInspectorEmpty")}
      />
    );
  }

  return (
    <InspectorShell
      itemKey={game.id}
      icon={<Gamepad2 className="size-4 text-ink-muted" />}
      title={game.name}
      closeLabel={t(lang, "upscalerCloseInspector")}
      onClose={onClose}
      footer={
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="md"
            className="flex-1"
            onClick={() => onOpenInExplorer(game.installDir, false)}
          >
            <FolderOpen className="size-4" />
            <span>{t(lang, "explorerBtn")}</span>
          </Button>
        </div>
      }
    >
      {/* 1. Game Properties */}
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          <InspectorPropertyRow
            label={t(lang, "upscalerPropPlatform")}
            value={game.platform}
          />
          <InspectorPropertyRow
            label={t(lang, "upscalerPropDlls")}
            mono
            value={`${game.dlls.length}`}
          />
          <InspectorPropertyRow
            label={t(lang, "startupPropSafety")}
            value={
              game.canSwap
                ? t(lang, "upscalerSafetySafe")
                : `${t(lang, "upscalerSafetyLocked")} (${game.antiCheat ?? "Anti-Cheat"})`
            }
            valueClassName={game.canSwap ? "text-success" : "text-warning"}
          />
        </InspectorPropertyList>

        {!game.canSwap && (
          <div className="mt-3 flex items-start gap-2 rounded-md bg-warning-soft/70 px-3 py-2 text-xs leading-relaxed text-warning">
            <ShieldAlert className="mt-0.5 size-3.5 shrink-0" />
            <span>
              {t(lang, "upscalerAntiCheatBannerPrefix")}{" "}
              <strong>{game.antiCheat ?? "Anti-Cheat"}</strong>.{" "}
              {t(lang, "upscalerAntiCheatBannerSuffix")}
            </span>
          </div>
        )}
      </InspectorSection>

      {/* 2. Detected Upscaler DLLs with 1-click Update + Version Picker + 1-click Revert */}
      <InspectorSection title={t(lang, "upscalerDetectedSection")}>
        <div className="space-y-3">
          {game.dlls.map((dll: GameUpscalerDll) => {
            const isBusy = busyDllPath === dll.fullPath;
            const kindCatalog = catalog.filter((c) => c.kind === dll.kind);
            const localizedNote = localizeGpuNote(lang, dll.gpuNote);

            return (
              <div
                key={dll.id}
                className="rounded-md border border-line bg-sunken/70 p-3 space-y-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-ink">
                      {kindFullName(lang, dll.kind)}
                    </div>
                    <div className="truncate font-mono text-[11px] text-ink-muted">
                      {dll.fileName}
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-xs font-medium text-ink tabular-nums">
                    v{dll.currentVersion}
                  </span>
                </div>

                <div className="space-y-1 text-[11px] text-ink-muted">
                  {dll.latestVersion && (
                    <div className="flex items-center justify-between gap-2">
                      <span>{t(lang, "upscalerLatestOfficial")}</span>
                      <span
                        className={cn(
                          "font-mono tabular-nums",
                          dll.updateAvailable ? "text-ink font-medium" : "text-success",
                        )}
                      >
                        v{dll.latestVersion}
                      </span>
                    </div>
                  )}
                  {dll.isSwapped && dll.originalVersion && (
                    <div className="flex items-center justify-between gap-2">
                      <span>{t(lang, "upscalerOriginalBackup")}</span>
                      <span className="font-mono tabular-nums text-ink-soft">
                        v{dll.originalVersion}
                      </span>
                    </div>
                  )}
                </div>

                {localizedNote && (
                  <div className="flex items-start gap-1.5 text-[11px] leading-relaxed text-ink-muted">
                    <Info className="mt-0.5 size-3 shrink-0" />
                    <span>{localizedNote}</span>
                  </div>
                )}

                {/* 1-Click Actions */}
                {game.canSwap && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                    {dll.updateAvailable && dll.latestVersion ? (
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={Boolean(busyDllPath)}
                        className="flex-1"
                        onClick={() => onSwapDll(dll.fullPath, dll.latestVersion!)}
                      >
                        {isBusy ? (
                          <>
                            <Loader2 className="size-3.5 animate-spin" />
                            <span>{t(lang, "upscalerUpdating")}</span>
                          </>
                        ) : (
                          <>
                            <ArrowUpCircle className="size-3.5" />
                            <span>
                              {t(lang, "upscalerUpdateTo")} v{dll.latestVersion}
                            </span>
                          </>
                        )}
                      </Button>
                    ) : (
                      <div className="inline-flex flex-1 items-center gap-1.5 text-[11px] font-medium text-success">
                        <CheckCircle2 className="size-3.5 shrink-0" />
                        <span>{t(lang, "upscalerUpToDate")}</span>
                      </div>
                    )}

                    {/* Optional Version Picker for power users */}
                    {kindCatalog.length > 1 && (
                      <DropdownMenu.Root>
                        <DropdownMenu.Trigger asChild>
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={Boolean(busyDllPath)}
                            aria-label={t(lang, "upscalerChooseVersionAria")}
                          >
                            <span>{t(lang, "upscalerVersionsBtn")}</span>
                            <ChevronDown className="size-3 text-ink-muted" />
                          </Button>
                        </DropdownMenu.Trigger>
                        <DropdownMenu.Portal>
                          <DropdownMenu.Content
                            align="end"
                            sideOffset={6}
                            className="z-50 max-h-64 min-w-[190px] overflow-y-auto rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                          >
                            {kindCatalog.map((entry) => {
                              const isCurrent =
                                entry.version === dll.currentVersion;
                              return (
                                <DropdownMenu.Item
                                  key={`${entry.kind}:${entry.version}`}
                                  disabled={isCurrent}
                                  onSelect={() =>
                                    onSwapDll(dll.fullPath, entry.version)
                                  }
                                  className="flex h-8 items-center justify-between gap-4 rounded-sm px-2.5 font-mono text-xs text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer disabled:opacity-50"
                                >
                                  <span>v{entry.version}</span>
                                  <span className="flex items-center gap-1.5 text-[11px] text-ink-muted">
                                    {entry.zipFileSize > 0 &&
                                      !entry.isCachedLocally &&
                                      formatBytes(entry.zipFileSize)}
                                    {isCurrent && (
                                      <Check className="size-3.5 text-ink" />
                                    )}
                                  </span>
                                </DropdownMenu.Item>
                              );
                            })}
                          </DropdownMenu.Content>
                        </DropdownMenu.Portal>
                      </DropdownMenu.Root>
                    )}

                    {/* 1-Click Reversible Backup Restore */}
                    {dll.isSwapped && (
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={Boolean(busyDllPath)}
                        className="w-full"
                        onClick={() => onRevertDll(dll.fullPath)}
                      >
                        {isBusy ? (
                          <Loader2 className="size-3.5 animate-spin" />
                        ) : (
                          <RotateCcw className="size-3.5" />
                        )}
                        <span>
                          {t(lang, "upscalerRevertTo")} v
                          {dll.originalVersion ?? "original"}
                        </span>
                      </Button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </InspectorSection>

      {/* 3. Install Directory */}
      <InspectorSection
        title={t(lang, "installLocationLabel")}
        action={
          <button
            type="button"
            onClick={() => {
              onCopyPath(game.installDir);
              copyFlash.trigger();
            }}
            className="inline-flex items-center gap-1 rounded-sm px-1.5 py-0.5 text-[11px] text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
          >
            {copyFlash.saved ? (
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
        <InspectorPathBlock path={game.installDir} />
      </InspectorSection>
    </InspectorShell>
  );
}

export function UpscalerView({
  report,
  loading,
  busyDllPath,
  inTauri,
  onRefresh,
  onSwapDll,
  onRevertDll,
  onOpenInExplorer,
  onCopyPath,
}: UpscalerViewProps) {
  const [tab, setTab] = useState<UpscalerTab>("all");
  const [search, setSearch] = useState("");
  const [activeId, setActiveId] = useState<string | null>(null);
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
      setActiveId(report.games[0]?.id ?? null);
    } else if (activeId && !report.games.some((g) => g.id === activeId)) {
      setActiveId(null);
    }
  }, [report, activeId]);

  const tabs: { id: UpscalerTab; label: string; count: number }[] = report
    ? [
        { id: "all", label: t(lang, "catAll"), count: report.gamesCount },
        {
          id: "updates",
          label: t(lang, "upscalerTabUpdates"),
          count: report.updatableCount,
        },
        {
          id: "swapped",
          label: t(lang, "upscalerTabSwapped"),
          count: report.swappedCount,
        },
        {
          id: "protected",
          label: t(lang, "upscalerTabProtected"),
          count: report.antiCheatCount,
        },
      ]
    : [];

  const filteredGames = useMemo(() => {
    if (!report) return [];
    const q = search.trim().toLowerCase();
    return report.games.filter((g) => {
      if (tab === "updates" && !g.hasUpdate) return false;
      if (tab === "swapped" && !g.hasSwapped) return false;
      if (tab === "protected" && g.canSwap) return false;
      if (q) {
        const dllText = g.dlls
          .map((d) => `${d.fileName} ${d.currentVersion} ${d.kind}`)
          .join(" ");
        const hay = `${g.name} ${g.platform} ${g.antiCheat ?? ""} ${dllText}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, tab, search]);

  const activeGame = useMemo(() => {
    if (!activeId || !report) return null;
    return report.games.find((g) => g.id === activeId) ?? null;
  }, [activeId, report]);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden animate-view">
      {/* 1. Top Metric Strip */}
      <section className="shrink-0 border-b border-line px-4 py-3 md:px-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "upscalerMetricGames")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.gamesCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "upscalerMetricUpdates")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  report && report.updatableCount > 0
                    ? "text-warning"
                    : "text-ink",
                )}
              >
                {report ? report.updatableCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "upscalerMetricSwapped")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.swappedCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "upscalerMetricProtected")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.antiCheatCount : "—"}
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {report && !loading && (
              <span className="hidden lg:inline text-xs text-ink-muted tabular-nums mr-1">
                {report.gpuName
                  ? `${report.gpuName} · ${formatDuration(report.durationMs)}`
                  : formatDuration(report.durationMs)}
              </span>
            )}
            <Button
              variant="secondary"
              size="md"
              onClick={() => onRefresh(true)}
              disabled={loading || Boolean(busyDllPath)}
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
                <Sparkles className="size-5" />
              )}
            </div>
            <h2 className="mt-4 text-sm font-semibold text-ink">
              {loading
                ? t(lang, "upscalerLoadingTitle")
                : t(lang, "upscalerTitle")}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
              {t(lang, "upscalerEmptyDesc")}
            </p>
            {!inTauri && !loading && (
              <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                {t(lang, "upscalerBrowserPreview")}
              </p>
            )}
          </div>
        </div>
      ) : (
        <>
          {/* Horizontal Underline Tabs */}
          <div
            role="tablist"
            aria-label={t(lang, "upscalerTabsAria")}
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
                      layoutId="akn-upscaler-tab"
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
                placeholder={t(lang, "upscalerSearchPlaceholder")}
                aria-label={t(lang, "upscalerSearchAria")}
                className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
              />
            </div>
          </div>

          {/* Split View: Scrollable Game List + 360px Desktop Inspector */}
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <div className="min-h-0 min-w-0 flex-1 overflow-y-auto divide-y divide-line">
              {filteredGames.length === 0 ? (
                <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                  <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                    <Sparkles className="size-5" />
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-ink">
                    {report.gamesCount === 0
                      ? t(lang, "upscalerNoGamesTitle")
                      : t(lang, "upscalerNoMatchTitle")}
                  </h3>
                  <p className="mt-1 max-w-sm text-xs text-ink-muted">
                    {report.gamesCount === 0
                      ? t(lang, "upscalerNoGamesDesc")
                      : t(lang, "upscalerNoMatchDesc")}
                  </p>
                </div>
              ) : (
                filteredGames.map((game) => {
                  const isActive = activeId === game.id;
                  const primaryUpdatable = game.dlls.find(
                    (d) => d.updateAvailable && d.gpuSupported,
                  ) ?? game.dlls.find((d) => d.updateAvailable);
                  const primarySwapped = game.dlls.find((d) => d.isSwapped);
                  const rowBusy = game.dlls.some(
                    (d) => d.fullPath === busyDllPath,
                  );

                  const summaryBadges = game.dlls
                    .map((d) => `${kindShortBadge(d.kind)} v${d.currentVersion}`)
                    .slice(0, 3)
                    .join(" · ");

                  return (
                    <ContextMenu.Root key={game.id}>
                      <ContextMenu.Trigger asChild>
                        <div
                          onClick={() => {
                            playSound("tick");
                            setActiveId(game.id);
                          }}
                          className={cn(
                            "group flex items-center gap-3 px-4 py-2.5 transition-colors duration-100 cursor-pointer md:px-5",
                            isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                          )}
                        >
                          <Gamepad2 className="size-4 shrink-0 text-ink-muted" />

                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span
                                className="truncate text-sm font-medium text-ink"
                                title={game.name}
                              >
                                {game.name}
                              </span>
                              {!game.canSwap && (
                                <Lock
                                  className="size-3 shrink-0 text-ink-muted"
                                  aria-label={t(lang, "upscalerSafetyLocked")}
                                />
                              )}
                            </div>
                            <div className="truncate font-mono text-xs text-ink-muted">
                              {game.platform} · {summaryBadges}
                            </div>
                          </div>

                          {/* Right: 1-Click Update / Revert or Anti-Cheat Shield */}
                          <div
                            className="flex shrink-0 items-center gap-2"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {!game.canSwap ? (
                              <span className="hidden text-xs text-ink-muted sm:inline">
                                {game.antiCheat ?? "Anti-Cheat"}
                              </span>
                            ) : primaryUpdatable &&
                              primaryUpdatable.latestVersion ? (
                              <Button
                                variant="primary"
                                size="sm"
                                aria-label={`${t(lang, "upscalerUpdateBtn")} ${game.name}`}
                                disabled={Boolean(busyDllPath)}
                                onClick={() =>
                                  onSwapDll(
                                    primaryUpdatable.fullPath,
                                    primaryUpdatable.latestVersion!,
                                  )
                                }
                              >
                                {rowBusy ? (
                                  <Loader2 className="size-3.5 animate-spin" />
                                ) : (
                                  <ArrowUpCircle className="size-3.5" />
                                )}
                                <span className="hidden sm:inline">
                                  {t(lang, "upscalerUpdateBtn")}
                                </span>
                              </Button>
                            ) : primarySwapped ? (
                              <Button
                                variant="secondary"
                                size="sm"
                                aria-label={`${t(lang, "auditRevert")} ${game.name}`}
                                disabled={Boolean(busyDllPath)}
                                onClick={() =>
                                  onRevertDll(primarySwapped.fullPath)
                                }
                              >
                                {rowBusy ? (
                                  <Loader2 className="size-3.5 animate-spin" />
                                ) : (
                                  <RotateCcw className="size-3.5" />
                                )}
                                <span className="hidden sm:inline">
                                  {t(lang, "auditRevert")}
                                </span>
                              </Button>
                            ) : (
                              <span className="hidden items-center gap-1 text-xs text-success sm:inline-flex">
                                <CheckCircle2 className="size-3.5" />
                                <span>{t(lang, "upscalerUpToDate")}</span>
                              </span>
                            )}
                          </div>
                        </div>
                      </ContextMenu.Trigger>

                      <ContextMenu.Portal>
                        <ContextMenu.Content className="z-50 min-w-52 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in">
                          <ContextMenu.Item
                            onSelect={() =>
                              onOpenInExplorer(game.installDir, false)
                            }
                            className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                          >
                            <span>{t(lang, "openFileLocation")}</span>
                            <FolderOpen className="size-4 text-ink-muted" />
                          </ContextMenu.Item>
                          <ContextMenu.Item
                            onSelect={() => onCopyPath(game.installDir)}
                            className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                          >
                            <span>{t(lang, "copyPath")}</span>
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
              <UpscalerInspector
                game={activeGame}
                catalog={report.catalog}
                busyDllPath={busyDllPath}
                lang={lang}
                onSwapDll={onSwapDll}
                onRevertDll={onRevertDll}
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
