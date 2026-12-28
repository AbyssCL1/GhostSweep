import { AnimatePresence, motion } from "motion/react";
import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { toastVariants } from "../../lib/motion";
import { useUiStore } from "../../stores/uiStore";

export function Toaster() {
  const toasts = useUiStore((s) => s.toasts);
  const dismissToast = useUiStore((s) => s.dismissToast);

  return (
    <div
      role="status"
      aria-live="polite"
      className="pointer-events-none fixed top-14 left-1/2 z-50 flex w-[calc(100vw-2rem)] max-w-[360px] -translate-x-1/2 flex-col gap-2"
    >
      <AnimatePresence mode="popLayout">
        {toasts.map((toast) => (
          <motion.div
            key={toast.id}
            layout="position"
            variants={toastVariants}
            initial="initial"
            animate="animate"
            exit="exit"
            className="pointer-events-auto relative overflow-hidden rounded-md border border-line bg-raised px-3.5 py-3 shadow-[var(--shadow-pop)]"
          >
            <div className="flex items-start gap-2.5">
              {toast.tone === "success" && (
                <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" />
              )}
              {toast.tone === "error" && (
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-danger" />
              )}
              {toast.tone === "warning" && (
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
              )}
              {toast.tone === "info" && (
                <Info className="mt-0.5 size-4 shrink-0 text-ink-soft" />
              )}
              <p className="flex-1 text-xs leading-relaxed text-ink">
                {toast.message}
              </p>
              <button
                type="button"
                onClick={() => dismissToast(toast.id)}
                aria-label="Dismiss notification"
                className="rounded-sm p-0.5 text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
              >
                <X className="size-3.5" />
              </button>
            </div>
            <div
              data-essential-motion
              className="absolute right-0 bottom-0 left-0 h-[2px] origin-left bg-accent/60"
              style={{
                animation: `akn-toast-drain ${toast.durationMs}ms linear forwards`,
              }}
            />
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}
