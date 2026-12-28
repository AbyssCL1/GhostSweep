import * as Dialog from "@radix-ui/react-dialog";
import { AnimatePresence, motion } from "motion/react";
import {
  ArrowRight,
  Download,
  ExternalLink,
  Loader2,
  X,
} from "lucide-react";
import { t } from "../lib/i18n";
import type { ResolvedLanguage } from "../lib/i18n";
import { backdropVariants, popVariants } from "../lib/motion";
import { useUiStore } from "../stores/uiStore";
import type {
  UpdateCheckResult,
  UpdateDownloadProgressEvent,
} from "../types/forensics";
import { formatBytes, formatShortDate } from "../utils/format";
import { Button } from "./ui/Button";

interface UpdateModalProps {
  open: boolean;
  updateInfo: UpdateCheckResult | null;
  installing: boolean;
  progress: UpdateDownloadProgressEvent | null;
  onOpenChange: (open: boolean) => void;
  onInstallUpdate: () => void;
  onOpenGithub: (url: string) => void;
}

function stageLabel(lang: ResolvedLanguage, stage: string): string {
  switch (stage) {
    case "verifying":
      return t(lang, "updateStageVerifying");
    case "applying":
      return t(lang, "updateStageApplying");
    case "restarting":
      return t(lang, "updateStageRestarting");
    default:
      return t(lang, "updateStageDownloading");
  }
}

export function UpdateModal({
  open,
  updateInfo,
  installing,
  progress,
  onOpenChange,
  onInstallUpdate,
  onOpenGithub,
}: UpdateModalProps) {
  const lang = useUiStore((s) => s.resolvedLanguage);

  return (
    <Dialog.Root
      open={open}
      onOpenChange={(next) => {
        if (!installing) onOpenChange(next);
      }}
    >
      <AnimatePresence>
        {open && updateInfo && (
          <Dialog.Portal forceMount>
            <Dialog.Overlay asChild>
              <motion.div
                variants={backdropVariants}
                initial="initial"
                animate="animate"
                exit="exit"
                className="fixed inset-0 z-50 bg-overlay"
              />
            </Dialog.Overlay>
            <Dialog.Content asChild>
              <motion.div
                variants={popVariants}
                initial="initial"
                animate="animate"
                exit="exit"
                className="fixed top-1/2 left-1/2 z-50 flex max-h-[82vh] w-[min(30rem,100vw-2rem)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-lg border border-line-strong bg-panel shadow-[var(--shadow-pop)]"
              >
                {/* Header */}
                <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
                  <div className="min-w-0">
                    <Dialog.Title className="text-sm font-semibold text-ink">
                      {t(lang, "updateModalTitle")}
                    </Dialog.Title>
                    <Dialog.Description className="mt-0.5 text-xs text-ink-muted">
                      {t(lang, "updateModalDesc")}
                    </Dialog.Description>
                  </div>
                  <button
                    type="button"
                    disabled={installing}
                    onClick={() => onOpenChange(false)}
                    aria-label={t(lang, "close")}
                    className="flex size-7 shrink-0 items-center justify-center rounded-sm text-ink-muted transition hover:bg-hover hover:text-ink disabled:opacity-40 cursor-pointer"
                  >
                    <X className="size-4" />
                  </button>
                </div>

                {/* Version Comparison & Metadata */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-sunken/50 px-5 py-3">
                  <div className="flex items-center gap-2 font-mono text-xs">
                    <span className="rounded-sm border border-line bg-panel px-2 py-0.5 text-ink-muted">
                      v{updateInfo.currentVersion}
                    </span>
                    <ArrowRight className="size-3.5 text-ink-muted" />
                    <span className="rounded-sm bg-success-soft px-2 py-0.5 font-semibold text-success">
                      v{updateInfo.latestVersion}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-xs text-ink-muted tabular-nums">
                    {updateInfo.assetSizeBytes && updateInfo.assetSizeBytes > 0 && (
                      <span className="font-mono">
                        {formatBytes(updateInfo.assetSizeBytes)}
                      </span>
                    )}
                    {updateInfo.publishedAt && (
                      <>
                        <span>·</span>
                        <span>
                          {formatShortDate(updateInfo.publishedAt, lang)}
                        </span>
                      </>
                    )}
                  </div>
                </div>

                {/* Release Notes */}
                <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                    {t(lang, "updateNotesHeading")}
                  </div>
                  <div className="mt-2 whitespace-pre-wrap rounded-md border border-line bg-sunken/60 px-3.5 py-3 text-xs leading-relaxed text-ink-soft">
                    {updateInfo.releaseNotes.trim() || t(lang, "updateNoNotes")}
                  </div>

                  {/* Live Download & Verification Progress */}
                  {installing && (
                    <div className="mt-4 space-y-2">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="flex items-center gap-2 text-ink-soft">
                          <Loader2 className="size-3.5 animate-spin text-ink-muted" />
                          <span>
                            {stageLabel(lang, progress?.stage ?? "downloading")}
                          </span>
                        </span>
                        <span className="font-mono text-ink tabular-nums">
                          {progress?.totalBytes
                            ? `${formatBytes(progress.downloadedBytes)} / ${formatBytes(progress.totalBytes)}`
                            : `${progress?.percent ?? 0}%`}
                        </span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-sunken">
                        <div
                          data-essential-motion
                          className="h-full w-full origin-left rounded-full bg-accent transition-transform duration-150 ease-out"
                          style={{
                            transform: `scaleX(${Math.max(0.03, (progress?.percent ?? 5) / 100)})`,
                          }}
                        />
                      </div>
                    </div>
                  )}
                </div>

                {/* Footer */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line bg-sunken/40 px-5 py-3">
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={installing}
                    onClick={() => onOpenGithub(updateInfo.htmlUrl)}
                  >
                    <ExternalLink className="size-3.5 text-ink-muted" />
                    <span>{t(lang, "updateViewGithubBtn")}</span>
                  </Button>

                  <div className="flex items-center gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={installing}
                      onClick={() => onOpenChange(false)}
                    >
                      {t(lang, "updateLaterBtn")}
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={installing || !updateInfo.downloadUrl}
                      onClick={onInstallUpdate}
                    >
                      {installing ? (
                        <>
                          <Loader2 className="size-3.5 animate-spin" />
                          <span>{t(lang, "updateInstallingBtn")}</span>
                        </>
                      ) : (
                        <>
                          <Download className="size-3.5" />
                          <span>{t(lang, "updateInstallBtn")}</span>
                        </>
                      )}
                    </Button>
                  </div>
                </div>
              </motion.div>
            </Dialog.Content>
          </Dialog.Portal>
        )}
      </AnimatePresence>
    </Dialog.Root>
  );
}
