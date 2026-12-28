import type { ReactNode } from "react";
import { motion } from "motion/react";
import { X } from "lucide-react";
import { cn } from "../../lib/hooks";
import { viewVariants } from "../../lib/motion";
import { playSound } from "../../lib/sound";

interface InspectorEmptyStateProps {
  icon: ReactNode;
  title: string;
  description: string;
}

export function InspectorEmptyState({
  icon,
  title,
  description,
}: InspectorEmptyStateProps) {
  return (
    <aside className="flex h-full w-full flex-col items-center justify-center bg-panel p-8 text-center">
      <div className="mb-3 flex size-10 items-center justify-center rounded-full border border-line bg-sunken text-ink-muted">
        {icon}
      </div>
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      <p className="mt-1 max-w-[220px] text-xs leading-relaxed text-ink-muted">
        {description}
      </p>
    </aside>
  );
}

interface InspectorShellProps {
  itemKey: string;
  icon: ReactNode;
  bareIcon?: boolean;
  title: string;
  closeLabel: string;
  onClose: () => void;
  footer?: ReactNode;
  children: ReactNode;
}

/**
 * Unified right-hand property sidebar shell shared across Scanner, Smart Uninstaller,
 * and System Audit. Eliminates nested "card soup" by dividing the sidebar itself with
 * crisp full-bleed hairlines and consistent typography.
 */
export function InspectorShell({
  itemKey,
  icon,
  bareIcon = false,
  title,
  closeLabel,
  onClose,
  footer,
  children,
}: InspectorShellProps) {
  return (
    <motion.aside
      key={itemKey}
      variants={viewVariants}
      initial="initial"
      animate="animate"
      className="flex h-full min-h-0 w-full flex-col overflow-hidden bg-panel"
    >
      {/* Unified Header (48px) */}
      <div className="flex h-12 shrink-0 items-center justify-between gap-2.5 border-b border-line px-4">
        <div className="flex min-w-0 items-center gap-2.5">
          <div
            className={cn(
              "flex shrink-0 items-center justify-center text-ink-muted",
              bareIcon
                ? "size-6"
                : "size-7 rounded-md border border-line bg-sunken",
            )}
          >
            {icon}
          </div>
          <h3 className="truncate text-sm font-semibold text-ink" title={title}>
            {title}
          </h3>
        </div>
        <button
          type="button"
          onClick={() => {
            playSound("close");
            onClose();
          }}
          aria-label={closeLabel}
          className="flex size-7 shrink-0 items-center justify-center rounded-sm text-ink-muted transition hover:bg-hover hover:text-ink cursor-pointer"
        >
          <X className="size-4" />
        </button>
      </div>

      {/* Full-bleed hairline-divided sections */}
      <div className="min-h-0 flex-1 overflow-y-auto divide-y divide-line">
        {children}
      </div>

      {/* Unified Sticky Action Footer */}
      {footer && (
        <div className="shrink-0 border-t border-line bg-panel px-4 py-3">
          {footer}
        </div>
      )}
    </motion.aside>
  );
}

interface InspectorSectionProps {
  title?: string;
  action?: ReactNode;
  className?: string;
  children: ReactNode;
}

export function InspectorSection({
  title,
  action,
  className,
  children,
}: InspectorSectionProps) {
  return (
    <section className={cn("px-4 py-3.5", className)}>
      {(title || action) && (
        <div className="mb-2.5 flex items-center justify-between gap-2">
          {title ? (
            <h4 className="text-[11px] font-medium text-ink-muted">{title}</h4>
          ) : (
            <span />
          )}
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

interface InspectorPropertyRowProps {
  label: string;
  value: ReactNode;
  mono?: boolean;
  valueClassName?: string;
}

export function InspectorPropertyRow({
  label,
  value,
  mono = false,
  valueClassName,
}: InspectorPropertyRowProps) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1.5 text-xs first:pt-0 last:pb-0">
      <dt className="shrink-0 text-ink-muted">{label}</dt>
      <dd
        className={cn(
          "min-w-0 text-right font-medium text-ink [overflow-wrap:anywhere]",
          mono && "font-mono tabular-nums",
          valueClassName,
        )}
      >
        {value}
      </dd>
    </div>
  );
}

export function InspectorPropertyList({
  children,
}: {
  children: ReactNode;
}) {
  return <dl className="divide-y divide-line-subtle">{children}</dl>;
}

export function InspectorPathBlock({ path }: { path: string }) {
  return (
    <div className="rounded-md bg-sunken px-2.5 py-2 font-mono text-[11px] leading-relaxed text-ink-soft [overflow-wrap:anywhere] select-all">
      {path}
    </div>
  );
}
