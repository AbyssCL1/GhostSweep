import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import * as ContextMenu from "@radix-ui/react-context-menu";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { AnimatePresence, motion } from "motion/react";
import {
  Archive,
  ArrowUpDown,
  Check,
  CheckSquare,
  ChevronDown,
  Copy,
  File,
  FileText,
  Film,
  FolderOpen,
  HardDrive,
  Image as ImageIcon,
  Loader2,
  Music,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Square,
  Trash2,
  Usb,
} from "lucide-react";
import { cn, useSavedFlash } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage, TranslationKey } from "../lib/i18n";
import { popVariants, SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  LargeFileCategory,
  LargeFileItem,
  LargeFileScanReport,
  StorageDriveInfo,
  StorageScanProgressEvent,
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

type CategoryFilter = "all" | LargeFileCategory;
type LargeFileSort = "size" | "date" | "name";

const SIZE_THRESHOLDS = [
  { bytes: 10 * 1024 * 1024, label: "> 10 MB" },
  { bytes: 50 * 1024 * 1024, label: "> 50 MB" },
  { bytes: 100 * 1024 * 1024, label: "> 100 MB" },
  { bytes: 500 * 1024 * 1024, label: "> 500 MB" },
  { bytes: 1024 * 1024 * 1024, label: "> 1 GB" },
] as const;

const CATEGORY_TABS: {
  id: CategoryFilter;
  labelKey: TranslationKey;
}[] = [
  { id: "all", labelKey: "largeCatAll" },
  { id: "document", labelKey: "largeCatDocument" },
  { id: "picture", labelKey: "largeCatPicture" },
  { id: "compressed", labelKey: "largeCatCompressed" },
  { id: "video", labelKey: "largeCatVideo" },
  { id: "audio", labelKey: "largeCatAudio" },
  { id: "other", labelKey: "largeCatOther" },
];

const SORT_LABEL_KEYS: Record<LargeFileSort, TranslationKey> = {
  size: "sortLargest",
  date: "sortNewest",
  name: "sortNameAZ",
};

interface StorageAnalyzerViewProps {
  drives: StorageDriveInfo[];
  selectedDrive: string;
  report: LargeFileScanReport | null;
  icons: Record<string, string>;
  scanning: boolean;
  progress: StorageScanProgressEvent | null;
  deleting: boolean;
  inTauri: boolean;
  onScanDrive: (rootPath: string) => void;
  onCancelScan: () => void;
  onDeleteFiles: (paths: string[]) => Promise<boolean>;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onCopyPath: (path: string) => void;
}

function getLargeFileIconKey(file: LargeFileItem): string {
  const ext = file.extension?.toLowerCase() ?? "";
  if (ext === "exe" || ext === "ico" || ext === "lnk") {
    return `exe:${file.id}`;
  }
  return ext ? `ext:${ext}` : "ext:__none__";
}

function categoryLabel(lang: ResolvedLanguage, cat: LargeFileCategory): string {
  switch (cat) {
    case "document":
      return t(lang, "largeCatDocument");
    case "picture":
      return t(lang, "largeCatPicture");
    case "compressed":
      return t(lang, "largeCatCompressed");
    case "video":
      return t(lang, "largeCatVideo");
    case "audio":
      return t(lang, "largeCatAudio");
    case "other":
      return t(lang, "largeCatOther");
  }
}

function CategoryFileIcon({
  category,
  className = "size-4",
}: {
  category: LargeFileCategory;
  className?: string;
}) {
  switch (category) {
    case "document":
      return <FileText className={cn(className, "text-ink-muted")} />;
    case "picture":
      return <ImageIcon className={cn(className, "text-ink-muted")} />;
    case "compressed":
      return <Archive className={cn(className, "text-ink-muted")} />;
    case "video":
      return <Film className={cn(className, "text-ink-muted")} />;
    case "audio":
      return <Music className={cn(className, "text-ink-muted")} />;
    case "other":
      return <File className={cn(className, "text-ink-muted")} />;
  }
}

function FileShellIcon({
  file,
  icons,
  sizeClass = "size-[18px]",
}: {
  file: LargeFileItem;
  icons: Record<string, string>;
  sizeClass?: string;
}) {
  const src = icons[getLargeFileIconKey(file)];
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
  return <CategoryFileIcon category={file.category} className="size-4 shrink-0" />;
}

function LargeFileInspector({
  file,
  icons,
  deleting,
  lang,
  onOpenInExplorer,
  onDeleteSingle,
  onCopyPath,
  onClose,
}: {
  file: LargeFileItem | null;
  icons: Record<string, string>;
  deleting: boolean;
  lang: ResolvedLanguage;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onDeleteSingle: (file: LargeFileItem) => void;
  onCopyPath: (path: string) => void;
  onClose: () => void;
}) {
  const copyFlash = useSavedFlash(1500);

  if (!file) {
    return (
      <InspectorEmptyState
        icon={<HardDrive className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "storageInspectorEmpty")}
      />
    );
  }

  return (
    <InspectorShell
      itemKey={file.id}
      icon={<FileShellIcon file={file} icons={icons} sizeClass="size-4" />}
      title={file.name}
      closeLabel={t(lang, "storageCloseInspector")}
      onClose={onClose}
      footer={
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="md"
            className="flex-1"
            onClick={() => onOpenInExplorer(file.path, true)}
          >
            <FolderOpen className="size-4" />
            <span>{t(lang, "explorerBtn")}</span>
          </Button>
          <Button
            variant="danger"
            size="md"
            disabled={deleting}
            className="flex-1"
            onClick={() => onDeleteSingle(file)}
          >
            {deleting ? (
              <>
                <Loader2 className="size-3.5 animate-spin" />
                <span>{t(lang, "storageMovingToBin")}</span>
              </>
            ) : (
              <>
                <Trash2 className="size-3.5" />
                <span>{t(lang, "storageMoveToBinShort")}</span>
              </>
            )}
          </Button>
        </div>
      }
    >
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          <InspectorPropertyRow
            label={t(lang, "storagePropKind")}
            value={categoryLabel(lang, file.category)}
          />
          <InspectorPropertyRow
            label={t(lang, "inspectorSize")}
            mono
            value={formatBytes(file.sizeBytes)}
          />
          {file.extension && (
            <InspectorPropertyRow
              label={t(lang, "storagePropExtension")}
              mono
              value={`.${file.extension}`}
            />
          )}
          {file.lastModified && (
            <InspectorPropertyRow
              label={t(lang, "inspectorModified")}
              value={formatShortDate(file.lastModified, lang)}
            />
          )}
          <InspectorPropertyRow
            label={t(lang, "storagePropSafety")}
            value={t(lang, "storageSafetySafe")}
          />
        </InspectorPropertyList>
      </InspectorSection>

      <InspectorSection
        title={t(lang, "inspectorFullPath")}
        action={
          <button
            type="button"
            onClick={() => {
              onCopyPath(file.path);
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
        <InspectorPathBlock path={file.path} />
      </InspectorSection>
    </InspectorShell>
  );
}

export function StorageAnalyzerView({
  drives,
  selectedDrive,
  report,
  icons,
  scanning,
  progress,
  deleting,
  inTauri,
  onScanDrive,
  onCancelScan,
  onDeleteFiles,
  onOpenInExplorer,
  onCopyPath,
}: StorageAnalyzerViewProps) {
  const [category, setCategory] = useState<CategoryFilter>("all");
  const [minBytes, setMinBytes] = useState<number>(SIZE_THRESHOLDS[0].bytes);
  const [search, setSearch] = useState("");
  const [sortMode, setSortMode] = useState<LargeFileSort>("size");
  const [activeId, setActiveId] = useState<string | null>(null);
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(
    () => new Set(),
  );
  const [isDragSelecting, setIsDragSelecting] = useState(false);

  const dragSelectModeRef = useRef<"select" | "deselect" | null>(null);
  const suppressCheckboxClickRef = useRef(false);
  const lastReportKeyRef = useRef<string | null>(null);

  const lang = useUiStore((s) => s.resolvedLanguage);
  const locale = lang === "es" ? "es-ES" : "en-US";

  useEffect(() => {
    const stopDrag = () => {
      dragSelectModeRef.current = null;
      setIsDragSelecting(false);
    };
    window.addEventListener("pointerup", stopDrag);
    window.addEventListener("blur", stopDrag);
    return () => {
      window.removeEventListener("pointerup", stopDrag);
      window.removeEventListener("blur", stopDrag);
    };
  }, []);

  // Auto-select first item once per fresh scan, while allowing X to keep inspector deselected
  useEffect(() => {
    if (!report) {
      setSelectedPaths(new Set());
      setActiveId(null);
      lastReportKeyRef.current = null;
      return;
    }
    const reportKey = `${report.drivePath}:${report.scannedAt}`;
    if (lastReportKeyRef.current !== reportKey) {
      lastReportKeyRef.current = reportKey;
      setSelectedPaths(new Set());
      setActiveId(report.files[0]?.id ?? null);
      setSearch("");
    } else {
      const existingPaths = new Set(report.files.map((f) => f.path));
      setSelectedPaths((prev) => {
        let changed = false;
        const next = new Set<string>();
        for (const p of prev) {
          if (existingPaths.has(p)) {
            next.add(p);
          } else {
            changed = true;
          }
        }
        return changed ? next : prev;
      });
      if (activeId && !report.files.some((f) => f.id === activeId)) {
        setActiveId(null);
      }
    }
  }, [report, activeId]);

  const thresholdFiles = useMemo(() => {
    if (!report) return [];
    return report.files.filter((f) => f.sizeBytes >= minBytes);
  }, [report, minBytes]);

  const categoryCounts = useMemo(() => {
    const counts: Record<CategoryFilter, number> = {
      all: thresholdFiles.length,
      document: 0,
      picture: 0,
      compressed: 0,
      video: 0,
      audio: 0,
      other: 0,
    };
    for (const f of thresholdFiles) {
      counts[f.category] += 1;
    }
    return counts;
  }, [thresholdFiles]);

  const visibleFiles = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = thresholdFiles.filter((f) => {
      if (category !== "all" && f.category !== category) return false;
      if (
        q &&
        !f.name.toLowerCase().includes(q) &&
        !f.parentDir.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });

    list.sort((a, b) => {
      if (sortMode === "name") {
        return a.name.localeCompare(b.name);
      }
      if (sortMode === "date") {
        return (b.lastModified ?? "").localeCompare(a.lastModified ?? "");
      }
      return b.sizeBytes - a.sizeBytes || a.name.localeCompare(b.name);
    });
    return list;
  }, [thresholdFiles, category, search, sortMode]);

  const visibleTotalBytes = useMemo(
    () => visibleFiles.reduce((acc, f) => acc + f.sizeBytes, 0),
    [visibleFiles],
  );

  const selectedStats = useMemo(() => {
    if (!report || selectedPaths.size === 0) {
      return { count: 0, bytes: 0 };
    }
    let bytes = 0;
    let count = 0;
    for (const f of report.files) {
      if (selectedPaths.has(f.path)) {
        bytes += f.sizeBytes;
        count += 1;
      }
    }
    return { count, bytes };
  }, [report, selectedPaths]);

  const activeFile = useMemo(() => {
    if (!activeId || !report) return null;
    return report.files.find((f) => f.id === activeId) ?? null;
  }, [activeId, report]);

  const setPathSelected = useCallback((path: string, selected: boolean) => {
    setSelectedPaths((prev) => {
      const has = prev.has(path);
      if (has === selected) return prev;
      const next = new Set(prev);
      if (selected) next.add(path);
      else next.delete(path);
      return next;
    });
  }, []);

  const selectAllVisible = useCallback(() => {
    if (visibleFiles.length === 0) return;
    playSound("select");
    setSelectedPaths(new Set(visibleFiles.map((f) => f.path)));
  }, [visibleFiles]);

  // Ctrl+A selects all currently visible large files
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== "a") return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable)
      ) {
        return;
      }
      if (visibleFiles.length === 0) return;
      e.preventDefault();
      selectAllVisible();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [visibleFiles, selectAllVisible]);

  const handleDeleteSelected = async () => {
    if (selectedPaths.size === 0 || deleting) return;
    const ok = await onDeleteFiles(Array.from(selectedPaths));
    if (ok) {
      setSelectedPaths(new Set());
    }
  };

  const handleDeleteSingle = async (file: LargeFileItem) => {
    if (deleting) return;
    const ok = await onDeleteFiles([file.path]);
    if (ok) {
      setSelectedPaths((prev) => {
        if (!prev.has(file.path)) return prev;
        const next = new Set(prev);
        next.delete(file.path);
        return next;
      });
    }
  };

  const currentDriveInfo = useMemo(
    () =>
      drives.find(
        (d) => d.rootPath.toLowerCase() === selectedDrive.toLowerCase(),
      ) ?? drives[0],
    [drives, selectedDrive],
  );

  const activeThresholdLabel =
    SIZE_THRESHOLDS.find((item) => item.bytes === minBytes)?.label ?? "> 10 MB";

  const currentDriveRoot =
    currentDriveInfo?.rootPath ?? (selectedDrive || "C:\\");

  const currentDriveTitle = currentDriveInfo
    ? `${currentDriveInfo.deviceId} ${currentDriveInfo.label || (currentDriveInfo.isRemovable ? t(lang, "storageRemovableDisk") : t(lang, "storageLocalDisk"))}`
    : currentDriveRoot;

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden animate-view">
      {/* =====================================================================
          1. TOP METRIC STRIP — Identical anatomy to Scanner, Uninstaller & Audit
         ===================================================================== */}
      <section className="shrink-0 border-b border-line px-4 py-3 md:px-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "largeMetricDetected")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? formatBytes(visibleTotalBytes) : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "largeMetricFiles")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? visibleFiles.length.toLocaleString(locale) : "—"}
              </div>
            </div>
            {currentDriveInfo && (
              <div>
                <div className="text-xs text-ink-muted">
                  {t(lang, "largeMetricFree")} ({currentDriveInfo.deviceId})
                </div>
                <div className="text-base font-semibold tabular-nums text-ink">
                  {formatBytes(currentDriveInfo.freeBytes)}
                </div>
              </div>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {report && !scanning && (
              <span className="hidden lg:inline text-xs text-ink-muted tabular-nums mr-1">
                {formatDuration(report.durationMs)}
              </span>
            )}

            {/* Drive selector using GhostSweep's standard Button + Radix DropdownMenu */}
            {drives.length > 0 && (
              <DropdownMenu.Root>
                <DropdownMenu.Trigger asChild>
                  <Button
                    variant="secondary"
                    size="md"
                    disabled={scanning}
                    aria-label={t(lang, "largeSelectDriveAria")}
                  >
                    {currentDriveInfo?.isRemovable ? (
                      <Usb className="size-3.5 text-ink-muted" />
                    ) : (
                      <HardDrive className="size-3.5 text-ink-muted" />
                    )}
                    <span className="max-w-[140px] truncate">
                      {currentDriveTitle}
                    </span>
                    <ChevronDown className="size-3.5 text-ink-muted" />
                  </Button>
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content
                    align="end"
                    sideOffset={6}
                    className="z-50 min-w-[230px] rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                  >
                    {drives.map((drive) => {
                      const isSelected =
                        drive.rootPath.toLowerCase() ===
                        currentDriveRoot.toLowerCase();
                      const labelText =
                        drive.label ||
                        (drive.isRemovable
                          ? t(lang, "storageRemovableDisk")
                          : t(lang, "storageLocalDisk"));

                      return (
                        <DropdownMenu.Item
                          key={drive.rootPath}
                          onSelect={() => {
                            playSound("select");
                            onScanDrive(drive.rootPath);
                          }}
                          className="flex items-center justify-between gap-4 rounded-sm px-2.5 py-2 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5 text-xs font-medium text-ink">
                              {drive.isRemovable ? (
                                <Usb className="size-3.5 shrink-0 text-ink-muted" />
                              ) : (
                                <HardDrive className="size-3.5 shrink-0 text-ink-muted" />
                              )}
                              <span className="truncate">
                                {drive.deviceId} {labelText}
                              </span>
                            </div>
                            <div className="mt-0.5 text-[11px] text-ink-muted tabular-nums">
                              {formatBytes(drive.freeBytes)}{" "}
                              {t(lang, "storageFreeSuffix")} /{" "}
                              {formatBytes(drive.totalBytes)}
                            </div>
                          </div>
                          {isSelected && (
                            <Check className="size-4 shrink-0 text-ink" />
                          )}
                        </DropdownMenu.Item>
                      );
                    })}
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>
            )}

            {scanning ? (
              <Button variant="secondary" size="md" onClick={onCancelScan}>
                <Square className="size-3.5 fill-current" />
                <span>{t(lang, "storageCancelScan")}</span>
              </Button>
            ) : (
              <Button
                variant="primary"
                size="md"
                disabled={!selectedDrive}
                onClick={() => onScanDrive(currentDriveRoot)}
              >
                <RefreshCw className="size-4 akn-icon-pop" />
                <span>
                  {report ? t(lang, "storageRescan") : t(lang, "storageScan")}
                </span>
              </Button>
            )}
          </div>
        </div>

        {/* Live Scan Progress Strip (only while actively scanning) */}
        <AnimatePresence>
          {scanning && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              transition={SPRINGS.smooth}
              className="overflow-hidden"
            >
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex min-w-0 items-center gap-2 text-ink-soft">
                  <Loader2 className="size-3.5 shrink-0 animate-spin text-ink" />
                  <span className="shrink-0">{t(lang, "storageScanning")}</span>
                  {progress && (
                    <span className="truncate font-mono text-[11px] text-ink-muted">
                      {progress.currentPath}
                    </span>
                  )}
                </div>
                {progress && (
                  <span className="shrink-0 font-mono text-[11px] text-ink-muted tabular-nums">
                    {progress.filesScanned.toLocaleString(locale)}{" "}
                    {t(lang, "inspectorFilesLabel")} ·{" "}
                    {formatDuration(progress.elapsedMs)}
                  </span>
                )}
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </section>

      {/* =====================================================================
          2. BODY: EMPTY STATE OR UNDERLINE TABS + TOOLBAR + SPLIT LIST/INSPECTOR
         ===================================================================== */}
      {!report ? (
        <div className="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
          <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
            <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink">
              {scanning ? (
                <Loader2 className="size-5 animate-spin" />
              ) : (
                <HardDrive className="size-5" />
              )}
            </div>
            <h2 className="mt-4 text-sm font-semibold text-ink">
              {scanning
                ? t(lang, "storageScanning")
                : t(lang, "storageEmptyTitle")}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
              {t(lang, "storageEmptyDesc")}
            </p>
            {!inTauri && (
              <p className="mt-3 rounded-md bg-warning-soft px-3 py-1.5 text-xs text-warning">
                {t(lang, "storageBrowserPreview")}
              </p>
            )}
            {!scanning && (
              <Button
                variant="primary"
                size="md"
                className="mt-5"
                disabled={!selectedDrive}
                onClick={() => onScanDrive(currentDriveRoot)}
              >
                <HardDrive className="size-4" />
                <span>
                  {t(lang, "storageScan")} {currentDriveRoot}
                </span>
              </Button>
            )}
          </div>
        </div>
      ) : (
        <>
          {/* Horizontal Underline Category Tabs — Identical to Scanner & Uninstaller */}
          <div
            role="tablist"
            aria-label={t(lang, "largeCatFilterAria")}
            className="flex shrink-0 items-center gap-0.5 sm:gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden border-b border-line bg-sunken/50 px-3 sm:px-4 md:px-5"
          >
            {CATEGORY_TABS.map((tab) => {
              const active = category === tab.id;
              const count = categoryCounts[tab.id];
              return (
                <button
                  key={tab.id}
                  role="tab"
                  type="button"
                  aria-selected={active}
                  onClick={() => {
                    playSound("select");
                    setCategory(tab.id);
                  }}
                  className={cn(
                    "relative inline-flex h-10 shrink-0 items-center gap-1.5 sm:gap-2 px-2 sm:px-3 text-xs font-medium transition cursor-pointer",
                    active ? "text-ink" : "text-ink-muted hover:text-ink-soft",
                  )}
                >
                  <span>{t(lang, tab.labelKey)}</span>
                  <span className="rounded-full bg-raised px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-muted tabular-nums">
                    {count}
                  </span>
                  {active && (
                    <motion.span
                      layoutId="akn-largefiles-tab"
                      transition={SPRINGS.snappy}
                      className="absolute right-2 bottom-0 left-2 h-[2px] rounded-full bg-accent"
                    />
                  )}
                </button>
              );
            })}
          </div>

          {/* Single Search, Size Threshold, Sort & Select Toolbar — Identical to Scanner */}
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-4 py-2.5 md:px-5">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-muted" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t(lang, "storageSearchPlaceholder")}
                aria-label={t(lang, "storageSearchAria")}
                className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
              />
            </div>

            {/* Minimum Size Threshold Dropdown */}
            <DropdownMenu.Root>
              <DropdownMenu.Trigger asChild>
                <Button
                  variant="secondary"
                  size="sm"
                  aria-label={t(lang, "largeSizeThresholdAria")}
                >
                  <SlidersHorizontal className="size-3.5 text-ink-muted" />
                  <span className="font-mono text-xs">
                    {activeThresholdLabel}
                  </span>
                </Button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  align="end"
                  sideOffset={6}
                  className="z-50 min-w-36 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in"
                >
                  {SIZE_THRESHOLDS.map((opt) => (
                    <DropdownMenu.Item
                      key={opt.bytes}
                      onSelect={() => {
                        playSound("tick");
                        setMinBytes(opt.bytes);
                      }}
                      className="flex h-8 items-center justify-between gap-4 rounded-sm px-2.5 font-mono text-xs text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                    >
                      <span>{opt.label}</span>
                      {minBytes === opt.bytes && (
                        <Check className="size-4 text-ink" />
                      )}
                    </DropdownMenu.Item>
                  ))}
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>

            {/* Sort Dropdown — Identical to Scanner & Uninstaller */}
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
                  {(["size", "date", "name"] as const).map((mode) => (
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

            <Button
              variant="secondary"
              size="sm"
              disabled={visibleFiles.length === 0}
              onClick={selectAllVisible}
            >
              {t(lang, "selectAll")}
            </Button>

            {selectedStats.count > 0 && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  playSound("select");
                  setSelectedPaths(new Set());
                }}
              >
                {t(lang, "clearLabel")} ({selectedStats.count})
              </Button>
            )}
          </div>

          {/* Side-by-Side Split View (Scrollable List + 360px Desktop Inspector) */}
          <div className="flex min-h-0 flex-1 overflow-hidden">
            <div className="relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
              <div
                className={cn(
                  "min-h-0 flex-1 overflow-y-auto divide-y divide-line pb-20",
                  isDragSelecting && "select-none",
                )}
              >
              {visibleFiles.length === 0 ? (
                <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                  <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
                    <Search className="size-5" />
                  </div>
                  <h3 className="mt-3 text-sm font-semibold text-ink">
                    {search ||
                    category !== "all" ||
                    minBytes > SIZE_THRESHOLDS[0].bytes
                      ? t(lang, "storageNoMatchTitle")
                      : t(lang, "largeNoFilesTitle")}
                  </h3>
                  <p className="mt-1 max-w-sm text-xs text-ink-muted">
                    {search ||
                    category !== "all" ||
                    minBytes > SIZE_THRESHOLDS[0].bytes
                      ? t(lang, "storageNoMatchDesc")
                      : t(lang, "largeNoFilesDesc")}
                  </p>
                </div>
              ) : (
                visibleFiles.map((file) => {
                  const isChecked = selectedPaths.has(file.path);
                  const isActive = activeId === file.id;

                  return (
                    <ContextMenu.Root key={file.id}>
                      <ContextMenu.Trigger asChild>
                        <div
                          onPointerEnter={() => {
                            const mode = dragSelectModeRef.current;
                            if (mode) {
                              setPathSelected(file.path, mode === "select");
                            }
                          }}
                          onClick={() => {
                            if (dragSelectModeRef.current) return;
                            playSound("tick");
                            setActiveId(file.id);
                          }}
                          className={cn(
                            "group flex items-center gap-3 px-4 py-2.5 transition-colors duration-100 cursor-pointer md:px-5",
                            isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                          )}
                        >
                          {/* Checkbox — Identical CheckSquare/Square drag-select button as Scanner */}
                          <button
                            type="button"
                            onPointerDown={(e) => {
                              if (e.button !== 0) return;
                              e.stopPropagation();
                              e.preventDefault();
                              const nextMode = isChecked
                                ? "deselect"
                                : "select";
                              dragSelectModeRef.current = nextMode;
                              suppressCheckboxClickRef.current = true;
                              setIsDragSelecting(true);
                              playSound("select");
                              setPathSelected(file.path, nextMode === "select");
                            }}
                            onClick={(e) => {
                              e.stopPropagation();
                              if (suppressCheckboxClickRef.current) {
                                suppressCheckboxClickRef.current = false;
                                return;
                              }
                              playSound("select");
                              setPathSelected(file.path, !isChecked);
                            }}
                            aria-label={`${isChecked ? (lang === "es" ? "Deseleccionar" : "Deselect") : (lang === "es" ? "Seleccionar" : "Select")} ${file.name}`}
                            className="flex size-5 shrink-0 items-center justify-center text-ink-muted transition hover:text-ink cursor-pointer"
                          >
                            {isChecked ? (
                              <CheckSquare className="size-4 text-ink" />
                            ) : (
                              <Square className="size-4" />
                            )}
                          </button>

                          {/* Native Windows Shell File Icon (unboxed, matching Smart Uninstaller) */}
                          <FileShellIcon
                            file={file}
                            icons={icons}
                            sizeClass="size-[18px]"
                          />

                          {/* Name + Parent Path */}
                          <div className="min-w-0 flex-1">
                            <div
                              className="truncate text-sm font-medium text-ink"
                              title={file.name}
                            >
                              {file.name}
                            </div>
                            <div
                              className="truncate font-mono text-xs text-ink-muted"
                              title={file.parentDir}
                            >
                              {file.parentDir}
                            </div>
                          </div>

                          {/* Right: Date (md+) & Size */}
                          <div className="flex shrink-0 items-center gap-4 text-right tabular-nums">
                            {file.lastModified && (
                              <span className="hidden text-xs text-ink-muted md:inline">
                                {formatShortDate(file.lastModified, lang)}
                              </span>
                            )}
                            <span className="min-w-[72px] font-mono text-xs font-medium text-ink">
                              {formatBytes(file.sizeBytes)}
                            </span>
                          </div>
                        </div>
                      </ContextMenu.Trigger>

                      <ContextMenu.Portal>
                        <ContextMenu.Content className="z-50 min-w-52 rounded-md border border-line bg-raised p-1 shadow-[var(--shadow-pop)] animate-pop-in">
                          <ContextMenu.Item
                            onSelect={() => onOpenInExplorer(file.path, true)}
                            className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                          >
                            <span>{t(lang, "openFileLocation")}</span>
                            <FolderOpen className="size-4 text-ink-muted" />
                          </ContextMenu.Item>
                          <ContextMenu.Item
                            onSelect={() => onCopyPath(file.path)}
                            className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-ink-soft outline-none transition hover:bg-hover hover:text-ink focus:bg-hover focus:text-ink cursor-pointer coarse:h-11"
                          >
                            <span>{t(lang, "copyPath")}</span>
                            <Copy className="size-4 text-ink-muted" />
                          </ContextMenu.Item>
                          <ContextMenu.Separator className="my-1 h-px bg-line" />
                          <ContextMenu.Item
                            disabled={deleting}
                            onSelect={() => void handleDeleteSingle(file)}
                            className="flex h-8 items-center justify-between gap-6 rounded-sm px-2.5 text-sm text-danger outline-none transition hover:bg-danger-soft focus:bg-danger-soft cursor-pointer coarse:h-11 disabled:opacity-50"
                          >
                            <span>{t(lang, "storageCtxMoveToBin")}</span>
                            <Trash2 className="size-4 text-danger" />
                          </ContextMenu.Item>
                        </ContextMenu.Content>
                      </ContextMenu.Portal>
                    </ContextMenu.Root>
                  );
                })
              )}
              </div>

              {/* Floating Selection Dock — Centered inside the list pane (never overlaps Inspector) */}
              <AnimatePresence>
                {selectedStats.count > 0 && (
                  <motion.div
                    variants={popVariants}
                    initial="initial"
                    animate="animate"
                    exit="exit"
                    className="pointer-events-none absolute inset-x-0 bottom-4 z-30 flex justify-center px-4"
                  >
                    <div className="pointer-events-auto flex w-full max-w-xl items-center justify-between gap-3 rounded-lg border border-line-strong bg-raised px-3.5 py-2.5 shadow-[var(--shadow-pop)] sm:px-4">
                      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs">
                        <span className="whitespace-nowrap font-medium text-ink tabular-nums">
                          {selectedStats.count}{" "}
                          {selectedStats.count === 1
                            ? t(lang, "largeSelectedSingle")
                            : t(lang, "largeSelectedPlural")}
                        </span>
                        <span className="whitespace-nowrap text-ink-muted tabular-nums">
                          · {formatBytes(selectedStats.bytes)}
                        </span>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={deleting}
                          onClick={() => {
                            playSound("select");
                            setSelectedPaths(new Set());
                          }}
                        >
                          {t(lang, "clearLabel")}
                        </Button>
                        <Button
                          variant="danger"
                          size="sm"
                          disabled={deleting}
                          onClick={() => void handleDeleteSelected()}
                        >
                          {deleting ? (
                            <>
                              <Loader2 className="size-3.5 animate-spin" />
                              <span>{t(lang, "storageMovingToBin")}</span>
                            </>
                          ) : (
                            <>
                              <Trash2 className="size-3.5" />
                              <span>{t(lang, "storageMoveToBinBtn")}</span>
                            </>
                          )}
                        </Button>
                      </div>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            {/* Desktop Side Inspector — Exact w-[360px] match with Scanner & Uninstaller */}
            <div className="hidden lg:flex h-full min-h-0 w-[360px] shrink-0 border-l border-line overflow-hidden">
              <LargeFileInspector
                file={activeFile}
                icons={icons}
                deleting={deleting}
                lang={lang}
                onOpenInExplorer={onOpenInExplorer}
                onDeleteSingle={(file) => void handleDeleteSingle(file)}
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
