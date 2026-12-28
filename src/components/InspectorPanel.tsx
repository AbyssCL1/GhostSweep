import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  AlertTriangle,
  Check,
  CheckSquare,
  Copy,
  Database,
  FileClock,
  FileCode2,
  FileText,
  Flame,
  Folder,
  FolderOpen,
  Save,
  ShieldAlert,
  Square,
} from "lucide-react";
import { useDelayed, useSavedFlash } from "../lib/hooks";
import { localizeContentTag, t } from "../lib/i18n";
import {
  localizeBackendEvidence,
  localizeBackendFindingName,
} from "../lib/localizeBackend";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import { Button } from "./ui/Button";
import {
  InspectorEmptyState,
  InspectorPathBlock,
  InspectorPropertyList,
  InspectorPropertyRow,
  InspectorSection,
  InspectorShell,
} from "./ui/InspectorLayout";
import type { FolderInspection, ScanFinding } from "../types/forensics";
import {
  extractAppErrorMessage,
  formatBytes,
  formatShortDate,
  getCategoryLabel,
} from "../utils/format";

interface InspectorPanelProps {
  finding: ScanFinding | null;
  isSelected: boolean;
  onToggleSelect: (id: string) => void;
  onOpenInExplorer: (path: string, reveal?: boolean) => void;
  onClose: () => void;
}

export function InspectorPanel({
  finding,
  isSelected,
  onToggleSelect,
  onOpenInExplorer,
  onClose,
}: InspectorPanelProps) {
  const [inspection, setInspection] = useState<FolderInspection | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [onlyUserData, setOnlyUserData] = useState(false);
  const lang = useUiStore((s) => s.resolvedLanguage);

  const showSkeleton = useDelayed(loading, 150);
  const copyFlash = useSavedFlash(1600);

  useEffect(() => {
    setInspection(null);
    setError(null);
    setOnlyUserData(false);

    if (
      !finding ||
      (finding.category !== "folder" && finding.category !== "saves")
    ) {
      setLoading(false);
      return;
    }

    if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
      setLoading(false);
      return;
    }

    let cancelled = false;
    setLoading(true);

    invoke<FolderInspection>("inspect_folder", { path: finding.path })
      .then((res) => {
        if (!cancelled) {
          setInspection(res);
          setLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(extractAppErrorMessage(err));
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [finding]);

  if (!finding) {
    return (
      <InspectorEmptyState
        icon={<FolderOpen className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "inspectorScannerEmpty")}
      />
    );
  }

  const isFilesystemDir =
    finding.category === "folder" || finding.category === "saves";
  const canOpenExplorer = isFilesystemDir || finding.category === "temp";

  const visibleEntries = inspection
    ? onlyUserData
      ? inspection.entries.filter((e) => e.isUserData)
      : inspection.entries
    : [];

  const handleCopyPath = async () => {
    try {
      await navigator.clipboard.writeText(finding.path);
      playSound("copy");
      copyFlash.trigger();
    } catch {
      playSound("error");
    }
  };

  const joinEntryPath = (rootPath: string, relativePath: string) => {
    const cleanRoot = rootPath.replace(/[\\/]+$/, "");
    const cleanRel = relativePath.replace(/^[\\/]+/, "");
    return `${cleanRoot}\\${cleanRel}`;
  };

  const categoryIcon =
    finding.category === "folder" ? (
      <Folder className="size-3.5" />
    ) : finding.category === "saves" ? (
      <Save className="size-3.5 text-warning" />
    ) : finding.category === "temp" ? (
      <FileClock className="size-3.5" />
    ) : finding.category === "registry" ? (
      <Database className="size-3.5" />
    ) : (
      <Flame className="size-3.5" />
    );

  const locale = lang === "es" ? "es-ES" : "en-US";

  return (
    <InspectorShell
      itemKey={finding.id}
      icon={categoryIcon}
      title={localizeBackendFindingName(lang, finding.name)}
      closeLabel={t(lang, "inspectorCloseDetails")}
      onClose={onClose}
      footer={
        <div className="flex items-center gap-2">
          {canOpenExplorer && (
            <Button
              variant="secondary"
              size="md"
              onClick={() =>
                onOpenInExplorer(finding.path, finding.category === "temp")
              }
            >
              <FolderOpen className="size-4 akn-icon-pop" />
              {t(lang, "explorerBtn")}
            </Button>
          )}
          <Button
            variant={isSelected ? "primary" : "secondary"}
            size="md"
            className="flex-1"
            onClick={() => onToggleSelect(finding.id)}
          >
            {isSelected ? (
              <>
                <CheckSquare className="size-4" />
                {t(lang, "selectedBtn")}
              </>
            ) : (
              <>
                <Square className="size-4" />
                {t(lang, "selectForCleanupBtn")}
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
            value={getCategoryLabel(finding.category, lang)}
          />
          <InspectorPropertyRow
            label={t(lang, "inspectorSize")}
            mono
            value={
              canOpenExplorer
                ? finding.sizeBytes > 0
                  ? formatBytes(finding.sizeBytes)
                  : t(lang, "emptySizeLabel")
                : "0 B"
            }
          />
          {canOpenExplorer && (
            <InspectorPropertyRow
              label={t(lang, "inspectorItems")}
              mono
              value={finding.fileCount.toLocaleString(locale)}
            />
          )}
          {finding.lastModified && (
            <InspectorPropertyRow
              label={t(lang, "inspectorModified")}
              value={formatShortDate(finding.lastModified, lang)}
            />
          )}
          <InspectorPropertyRow
            label={t(lang, "inspectorLocation")}
            value={finding.sourceRoot}
          />
          {finding.identifiedApp && (
            <InspectorPropertyRow
              label={t(lang, "inspectorSoftware")}
              value={finding.identifiedApp}
            />
          )}
          {finding.identifiedVendor && (
            <InspectorPropertyRow
              label={t(lang, "inspectorPublisher")}
              value={finding.identifiedVendor}
            />
          )}
        </InspectorPropertyList>

        {(finding.category === "saves" || finding.contentTags.length > 0) && (
          <div className="mt-3 rounded-md bg-warning-soft px-3 py-2 space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-medium text-warning">
              <AlertTriangle className="size-3.5 shrink-0" />
              <span>{t(lang, "inspectorSavesWarning")}</span>
            </div>
            {finding.contentTags.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {finding.contentTags.map((tag) => (
                  <span
                    key={tag}
                    className="inline-flex h-5 items-center rounded-full bg-panel/70 px-2 text-[11px] font-medium text-warning"
                  >
                    {localizeContentTag(lang, tag)}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </InspectorSection>

      {/* 2. Full Path */}
      <InspectorSection
        title={t(lang, "inspectorFullPath")}
        action={
          <button
            type="button"
            onClick={() => void handleCopyPath()}
            className="inline-flex items-center gap-1 rounded-sm px-1.5 py-0.5 text-[11px] text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
          >
            {copyFlash.saved ? (
              <>
                <Check className="size-3 text-success" />
                <span className="text-success">{t(lang, "inspectorCopied")}</span>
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
        <InspectorPathBlock path={finding.path} />
      </InspectorSection>

      {/* 3. Detection Evidence */}
      {finding.evidence.length > 0 && (
        <InspectorSection title={t(lang, "inspectorEvidence")}>
          <ul className="space-y-1.5">
            {finding.evidence.map((item, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 text-xs leading-relaxed text-ink-soft [overflow-wrap:anywhere]"
              >
                <span className="mt-2 size-1 shrink-0 rounded-full bg-ink-muted" />
                <span className="min-w-0">
                  {localizeBackendEvidence(lang, item)}
                </span>
              </li>
            ))}
          </ul>
        </InspectorSection>
      )}

      {/* 4. Folder Contents (filesystem directories only) */}
      {isFilesystemDir && (
        <InspectorSection
          title={
            inspection
              ? `${t(lang, "inspectorContentsSummary")} · ${inspection.totalFiles} ${t(lang, "inspectorFilesLabel")}, ${inspection.totalDirs} ${t(lang, "inspectorFoldersLabel")}`
              : t(lang, "inspectorFolderContents")
          }
          action={
            inspection && inspection.userDataFiles > 0 ? (
              <button
                type="button"
                onClick={() => {
                  playSound("tick");
                  setOnlyUserData((v) => !v);
                }}
                className={`inline-flex h-5 items-center rounded-full px-2 text-[11px] font-medium transition cursor-pointer ${
                  onlyUserData
                    ? "bg-warning-soft text-warning"
                    : "bg-chip text-ink-soft hover:bg-hover hover:text-ink"
                }`}
              >
                {t(lang, "inspectorUserFiles")} ({inspection.userDataFiles})
              </button>
            ) : undefined
          }
        >
          {showSkeleton && (
            <div className="space-y-1.5">
              {[0, 1, 2, 3].map((row) => (
                <div
                  key={row}
                  className="h-5 w-full animate-pulse rounded-sm bg-hover"
                />
              ))}
            </div>
          )}

          {error && !loading && (
            <div className="flex items-start gap-2 rounded-md bg-danger-soft px-3 py-2 text-xs text-danger">
              <ShieldAlert className="mt-0.5 size-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {!loading && !error && !inspection && (
            <div className="py-2 text-xs text-ink-muted">
              {t(lang, "inspectorBrowseDesktopOnly")}
            </div>
          )}

          {!loading && !error && inspection && (
            <div className="overflow-hidden rounded-md bg-sunken">
              {visibleEntries.length === 0 ? (
                <div className="px-3 py-4 text-center text-xs text-ink-muted">
                  {onlyUserData
                    ? t(lang, "inspectorNoMatchingUserFiles")
                    : t(lang, "inspectorEmptyFolder")}
                </div>
              ) : (
                <div className="max-h-56 overflow-y-auto divide-y divide-line-subtle">
                  {visibleEntries.map((entry, idx) => {
                    const entryFullPath = joinEntryPath(
                      inspection.rootPath,
                      entry.relativePath,
                    );
                    return (
                      <div
                        key={idx}
                        onDoubleClick={() =>
                          onOpenInExplorer(entryFullPath, !entry.isDir)
                        }
                        title={t(lang, "inspectorDoubleClickExplorer")}
                        className="flex items-center justify-between gap-2 px-2.5 py-1.5 transition hover:bg-hover/60 cursor-default"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          {entry.isDir ? (
                            <Folder className="size-3.5 shrink-0 text-ink-muted" />
                          ) : entry.isUserData ? (
                            <FileCode2 className="size-3.5 shrink-0 text-warning" />
                          ) : (
                            <FileText className="size-3.5 shrink-0 text-ink-muted" />
                          )}
                          <span className="truncate font-mono text-[11px] text-ink-soft">
                            {entry.relativePath}
                          </span>
                        </div>
                        {!entry.isDir && (
                          <span className="shrink-0 font-mono text-[11px] tabular-nums text-ink-muted">
                            {formatBytes(entry.sizeBytes)}
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {inspection.truncated && (
                <div className="border-t border-line px-3 py-1.5 text-center text-[11px] text-ink-muted">
                  {t(lang, "inspectorTruncatedNotice")}
                </div>
              )}
            </div>
          )}
        </InspectorSection>
      )}
    </InspectorShell>
  );
}
