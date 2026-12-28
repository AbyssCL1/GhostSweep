import { useEffect, useMemo, useRef, useState } from "react";
import { motion } from "motion/react";
import {
  AlertTriangle,
  Check,
  Copy,
  Cpu,
  Info,
  Loader2,
  MemoryStick,
  Monitor,
  RefreshCw,
  Search,
  Usb,
} from "lucide-react";
import { cn, useSavedFlash } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage } from "../lib/i18n";
import { SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  DisplayHardwareDevice,
  HardwareInspectorReport,
  HardwareLinkStatus,
  PcieHardwareDevice,
  RamSlotHardware,
  UsbHardwareDevice,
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

type HardwareTab = "usb" | "pcie" | "ram" | "displays";

type SelectedHardwareItem =
  | { tab: "usb"; item: UsbHardwareDevice }
  | { tab: "pcie"; item: PcieHardwareDevice }
  | { tab: "ram"; item: RamSlotHardware }
  | { tab: "displays"; item: DisplayHardwareDevice };

interface HardwareInspectorViewProps {
  report: HardwareInspectorReport | null;
  loading: boolean;
  onRefresh: () => void;
  onCopyText: (text: string, toastMessage: string) => void;
}

function statusLabel(lang: ResolvedLanguage, status: HardwareLinkStatus): string {
  switch (status) {
    case "bottleneck":
      return t(lang, "hwStatusBottleneck");
    case "info":
      return t(lang, "hwStatusInfo");
    default:
      return t(lang, "hwStatusOptimal");
  }
}

function statusColorClass(status: HardwareLinkStatus): string {
  switch (status) {
    case "bottleneck":
      return "text-warning";
    case "info":
      return "text-ink-soft";
    default:
      return "text-success";
  }
}

function formatRamCapacity(bytes: number): string {
  if (bytes === 0) return "—";
  const gib = bytes / (1024 * 1024 * 1024);
  if (Number.isInteger(gib) || Math.abs(gib - Math.round(gib)) < 0.05) {
    return `${Math.round(gib)} GB`;
  }
  return formatBytes(bytes);
}

function localizeChannelMode(lang: ResolvedLanguage, mode: string): string {
  if (lang === "en") return mode;
  if (mode === "Dual-Channel") return "Doble Canal";
  if (mode === "Single-Channel") return "Un Canal";
  if (mode.includes("Misplaced")) return "Un Canal (Mal ubicados)";
  return mode;
}

function buildHardwareSummaryMarkdown(
  report: HardwareInspectorReport,
  lang: ResolvedLanguage,
): string {
  const lines = [
    `**GhostSweep Hardware Inspector** (${report.totalBottlenecks} ${lang === "es" ? "cuellos de botella" : "bottlenecks"})`,
    `- **RAM:** ${formatRamCapacity(report.ramTotalBytes)} · ${report.ramPopulatedSlots}/${report.ramTotalSlots} slots (${report.ramChannelMode})`,
  ];
  for (const d of report.displays) {
    lines.push(
      `- **Display:** ${d.name} (${d.connector}, ${d.width}×${d.height} @ ${d.currentHz}/${d.maxHz} Hz · ${d.gpuName})`,
    );
  }
  const topPcie = report.pcieDevices.slice(0, 4);
  for (const p of topPcie) {
    lines.push(
      `- **PCIe:** ${p.name} — ${p.currentLinkLabel} (max ${p.maxLinkLabel})`,
    );
  }
  lines.push(
    `- **USB:** ${report.usbCount} connected (${report.usbBottlenecks} bottlenecks)`,
  );
  return lines.join("\n");
}

function HardwareInspectorPanel({
  selected,
  lang,
  onCopySummary,
  onClose,
}: {
  selected: SelectedHardwareItem | null;
  lang: ResolvedLanguage;
  onCopySummary: (text: string) => void;
  onClose: () => void;
}) {
  const copyFlash = useSavedFlash(1500);

  if (!selected) {
    return (
      <InspectorEmptyState
        icon={<Cpu className="size-4" />}
        title={t(lang, "inspectorDetailsTitle")}
        description={t(lang, "hwInspectorEmpty")}
      />
    );
  }

  const icon =
    selected.tab === "usb" ? (
      <Usb className="size-4 text-ink-muted" />
    ) : selected.tab === "pcie" ? (
      <Cpu className="size-4 text-ink-muted" />
    ) : selected.tab === "ram" ? (
      <MemoryStick className="size-4 text-ink-muted" />
    ) : (
      <Monitor className="size-4 text-ink-muted" />
    );

  const title =
    selected.tab === "ram"
      ? selected.item.slotLabel
      : selected.item.name;

  const status = selected.item.status;
  const statusNote = selected.item.statusNote;

  const buildSingleItemCopy = (): string => {
    if (selected.tab === "usb") {
      const u = selected.item;
      return `${u.name} | ${u.currentSpeed} (max ${u.maxDeviceSpeed}) | ${u.hubName} Port ${u.portNumber} | VID:${u.vendorId} PID:${u.productId}`;
    }
    if (selected.tab === "pcie") {
      const p = selected.item;
      return `${p.name} | PCIe ${p.currentLinkLabel} (max ${p.maxLinkLabel}) | ${p.pnpId}`;
    }
    if (selected.tab === "ram") {
      const r = selected.item;
      return r.populated
        ? `${r.slotLabel} | ${formatRamCapacity(r.capacityBytes)} ${r.memoryType} @ ${r.configuredMtS ?? "?"} MT/s (rated ${r.ratedMtS ?? "?"} MT/s)`
        : `${r.slotLabel} | Empty`;
    }
    const d = selected.item;
    return `${d.name} | ${d.connector} | ${d.width}x${d.height} @ ${d.currentHz}/${d.maxHz} Hz | ${d.gpuName}`;
  };

  return (
    <InspectorShell
      itemKey={selected.item.id}
      icon={icon}
      title={title}
      closeLabel={t(lang, "hwCloseInspector")}
      onClose={onClose}
      footer={
        <Button
          variant="secondary"
          size="md"
          className="w-full"
          onClick={() => {
            onCopySummary(buildSingleItemCopy());
            copyFlash.trigger();
          }}
        >
          {copyFlash.saved ? (
            <Check className="size-4 text-success" />
          ) : (
            <Copy className="size-4" />
          )}
          <span>
            {copyFlash.saved ? t(lang, "inspectorCopied") : t(lang, "inspectorCopy")}
          </span>
        </Button>
      }
    >
      <InspectorSection title={t(lang, "inspectorProperties")}>
        <InspectorPropertyList>
          {selected.tab === "usb" && (
            <>
              <InspectorPropertyRow
                label={t(lang, "hwPropStatus")}
                value={statusLabel(lang, status)}
                valueClassName={cn("font-semibold", statusColorClass(status))}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropCurrentSpeed")}
                mono
                value={selected.item.currentSpeed}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropMaxSpeed")}
                mono
                value={selected.item.maxDeviceSpeed}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropUsbSpec")}
                mono
                value={selected.item.usbSpec}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropHub")}
                value={selected.item.hubName}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropPort")}
                mono
                value={`#${selected.item.portNumber}`}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropPortCap")}
                value={
                  selected.item.portSupportsUsb3
                    ? t(lang, "hwYes")
                    : t(lang, "hwNo")
                }
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropVidPid")}
                mono
                value={`${selected.item.vendorId}:${selected.item.productId}`}
              />
              {selected.item.manufacturer && (
                <InspectorPropertyRow
                  label={t(lang, "inspectorPublisher")}
                  value={selected.item.manufacturer}
                />
              )}
              {selected.item.deviceClass && (
                <InspectorPropertyRow
                  label={t(lang, "hwPropClass")}
                  value={selected.item.deviceClass}
                />
              )}
            </>
          )}

          {selected.tab === "pcie" && (
            <>
              <InspectorPropertyRow
                label={t(lang, "hwPropStatus")}
                value={statusLabel(lang, status)}
                valueClassName={cn("font-semibold", statusColorClass(status))}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropCurrentLink")}
                mono
                value={selected.item.currentLinkLabel}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropMaxLink")}
                mono
                value={selected.item.maxLinkLabel}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropClass")}
                value={selected.item.deviceClass}
              />
              {selected.item.manufacturer && (
                <InspectorPropertyRow
                  label={t(lang, "inspectorPublisher")}
                  value={selected.item.manufacturer}
                />
              )}
              {selected.item.location && (
                <InspectorPropertyRow
                  label={t(lang, "hwPropLocation")}
                  mono
                  value={selected.item.location}
                />
              )}
            </>
          )}

          {selected.tab === "ram" && (
            <>
              <InspectorPropertyRow
                label={t(lang, "hwPropSlot")}
                mono
                value={selected.item.slotLabel}
              />
              {selected.item.populated ? (
                <>
                  <InspectorPropertyRow
                    label={t(lang, "hwPropStatus")}
                    value={statusLabel(lang, status)}
                    valueClassName={cn("font-semibold", statusColorClass(status))}
                  />
                  <InspectorPropertyRow
                    label={t(lang, "hwPropCapacity")}
                    mono
                    value={formatRamCapacity(selected.item.capacityBytes)}
                  />
                  <InspectorPropertyRow
                    label={t(lang, "hwPropType")}
                    mono
                    value={selected.item.memoryType}
                  />
                  {selected.item.configuredMtS !== null && (
                    <InspectorPropertyRow
                      label={t(lang, "hwPropConfiguredSpeed")}
                      mono
                      value={`${selected.item.configuredMtS} MT/s`}
                    />
                  )}
                  {selected.item.ratedMtS !== null && (
                    <InspectorPropertyRow
                      label={t(lang, "hwPropRatedSpeed")}
                      mono
                      value={`${selected.item.ratedMtS} MT/s`}
                    />
                  )}
                  {selected.item.bankLabel && (
                    <InspectorPropertyRow
                      label={t(lang, "hwPropBank")}
                      mono
                      value={selected.item.bankLabel}
                    />
                  )}
                  {selected.item.voltageMv !== null && (
                    <InspectorPropertyRow
                      label={t(lang, "hwPropVoltage")}
                      mono
                      value={`${(selected.item.voltageMv / 1000).toFixed(2)} V`}
                    />
                  )}
                  {selected.item.manufacturer && (
                    <InspectorPropertyRow
                      label={t(lang, "inspectorPublisher")}
                      value={selected.item.manufacturer}
                    />
                  )}
                  {selected.item.partNumber && (
                    <InspectorPropertyRow
                      label={t(lang, "hwPropPartNumber")}
                      mono
                      value={selected.item.partNumber}
                    />
                  )}
                </>
              ) : (
                <InspectorPropertyRow
                  label={t(lang, "hwPropStatus")}
                  value={t(lang, "hwSlotEmpty")}
                  valueClassName="text-ink-muted"
                />
              )}
            </>
          )}

          {selected.tab === "displays" && (
            <>
              <InspectorPropertyRow
                label={t(lang, "hwPropStatus")}
                value={statusLabel(lang, status)}
                valueClassName={cn("font-semibold", statusColorClass(status))}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropConnector")}
                mono
                value={selected.item.connector}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropGpu")}
                value={selected.item.gpuName}
                valueClassName={
                  selected.item.gpuIsIntegrated && status === "bottleneck"
                    ? "text-warning"
                    : "text-ink"
                }
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropResolution")}
                mono
                value={`${selected.item.width} × ${selected.item.height}`}
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropRefresh")}
                mono
                value={`${selected.item.currentHz} Hz`}
                valueClassName={
                  selected.item.maxHz > selected.item.currentHz + 1
                    ? "text-warning font-semibold"
                    : "text-ink"
                }
              />
              <InspectorPropertyRow
                label={t(lang, "hwPropMaxRefresh")}
                mono
                value={`${selected.item.maxHz} Hz`}
              />
              {selected.item.bitsPerChannel !== null && (
                <InspectorPropertyRow
                  label={t(lang, "hwPropColorDepth")}
                  mono
                  value={`${selected.item.bitsPerChannel}-bit`}
                />
              )}
              <InspectorPropertyRow
                label={t(lang, "hwPropHdr")}
                value={
                  selected.item.hdrEnabled
                    ? t(lang, "hwHdrOn")
                    : selected.item.hdrSupported
                      ? t(lang, "hwHdrSupportedOff")
                      : t(lang, "hwHdrUnsupported")
                }
              />
            </>
          )}
        </InspectorPropertyList>

        {statusNote && (
          <div
            className={cn(
              "mt-3 flex items-start gap-2 rounded-md px-3 py-2.5 text-xs leading-relaxed",
              status === "bottleneck"
                ? "bg-warning-soft/70 text-warning"
                : "bg-sunken text-ink-soft",
            )}
          >
            {status === "bottleneck" ? (
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
            ) : (
              <Info className="mt-0.5 size-3.5 shrink-0 text-ink-muted" />
            )}
            <span>{statusNote}</span>
          </div>
        )}
      </InspectorSection>
    </InspectorShell>
  );
}

export function HardwareInspectorView({
  report,
  loading,
  onRefresh,
  onCopyText,
}: HardwareInspectorViewProps) {
  const lang = useUiStore((s) => s.resolvedLanguage);
  const [activeTab, setActiveTab] = useState<HardwareTab>("usb");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const lastAutoSelectKeyRef = useRef<string | null>(null);
  const copyAllFlash = useSavedFlash(1600);

  const filteredUsb = useMemo(() => {
    if (!report) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return report.usbDevices;
    return report.usbDevices.filter((u) =>
      `${u.name} ${u.hubName} ${u.manufacturer ?? ""} ${u.currentSpeed} ${u.vendorId}:${u.productId}`
        .toLowerCase()
        .includes(q),
    );
  }, [report, searchQuery]);

  const filteredPcie = useMemo(() => {
    if (!report) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return report.pcieDevices;
    return report.pcieDevices.filter((p) =>
      `${p.name} ${p.deviceClass} ${p.manufacturer ?? ""} ${p.currentLinkLabel} ${p.maxLinkLabel}`
        .toLowerCase()
        .includes(q),
    );
  }, [report, searchQuery]);

  // Keep selected item synced with active tab unless user dismissed inspector
  const currentTabIds = useMemo(() => {
    if (!report) return [];
    if (activeTab === "usb") return filteredUsb.map((u) => u.id);
    if (activeTab === "pcie") return filteredPcie.map((p) => p.id);
    if (activeTab === "ram") return report.ramSlots.map((r) => r.id);
    return report.displays.map((d) => d.id);
  }, [report, activeTab, filteredUsb, filteredPcie]);

  // Auto-select the first device ONLY when switching tabs or loading a fresh report —
  // never re-select after the user clicks the inspector close (X) button.
  useEffect(() => {
    if (!report || currentTabIds.length === 0) {
      setSelectedId(null);
      return;
    }
    const key = `${report.scannedAt}:${activeTab}`;
    if (lastAutoSelectKeyRef.current !== key) {
      lastAutoSelectKeyRef.current = key;
      setSelectedId(currentTabIds[0]!);
    }
  }, [report, activeTab, currentTabIds]);

  const selectedItem = useMemo<SelectedHardwareItem | null>(() => {
    if (!report || !selectedId) return null;
    if (activeTab === "usb") {
      const item = report.usbDevices.find((u) => u.id === selectedId);
      return item ? { tab: "usb", item } : null;
    }
    if (activeTab === "pcie") {
      const item = report.pcieDevices.find((p) => p.id === selectedId);
      return item ? { tab: "pcie", item } : null;
    }
    if (activeTab === "ram") {
      const item = report.ramSlots.find((r) => r.id === selectedId);
      return item ? { tab: "ram", item } : null;
    }
    const item = report.displays.find((d) => d.id === selectedId);
    return item ? { tab: "displays", item } : null;
  }, [report, activeTab, selectedId]);

  const tabs: {
    id: HardwareTab;
    label: string;
    badge: string | number | null;
    hasBottleneck: boolean;
  }[] = [
    {
      id: "usb",
      label: t(lang, "hwTabUsb"),
      badge: report ? report.usbCount : null,
      hasBottleneck: (report?.usbBottlenecks ?? 0) > 0,
    },
    {
      id: "pcie",
      label: t(lang, "hwTabPcie"),
      badge: report ? report.pcieCount : null,
      hasBottleneck: (report?.pcieBottlenecks ?? 0) > 0,
    },
    {
      id: "ram",
      label: t(lang, "hwTabRam"),
      badge: report
        ? `${report.ramPopulatedSlots}/${report.ramTotalSlots}`
        : null,
      hasBottleneck: (report?.ramBottlenecks ?? 0) > 0,
    },
    {
      id: "displays",
      label: t(lang, "hwTabDisplays"),
      badge: report ? report.displayCount : null,
      hasBottleneck: (report?.displayBottlenecks ?? 0) > 0,
    },
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Top Metric Strip */}
      <section className="shrink-0 border-b border-line px-4 py-3.5 md:px-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="grid grid-cols-2 gap-x-6 gap-y-2 sm:flex sm:items-center sm:gap-7">
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "hwMetricBottlenecks")}
              </div>
              <div
                className={cn(
                  "text-base font-semibold tabular-nums",
                  report
                    ? report.totalBottlenecks > 0
                      ? "text-warning"
                      : "text-success"
                    : "text-ink",
                )}
              >
                {report ? report.totalBottlenecks : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "hwMetricUsb")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.usbCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "hwMetricPcie")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report ? report.pcieCount : "—"}
              </div>
            </div>
            <div>
              <div className="text-xs text-ink-muted">
                {t(lang, "hwMetricRam")}
              </div>
              <div className="text-base font-semibold tabular-nums text-ink">
                {report && report.ramTotalBytes > 0
                  ? `${formatRamCapacity(report.ramTotalBytes)} · ${localizeChannelMode(lang, report.ramChannelMode)}`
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
            {report && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  onCopyText(
                    buildHardwareSummaryMarkdown(report, lang),
                    t(lang, "hwCopiedSpecs"),
                  );
                  copyAllFlash.trigger();
                }}
              >
                {copyAllFlash.saved ? (
                  <Check className="size-3.5 text-success" />
                ) : (
                  <Copy className="size-3.5 text-ink-muted" />
                )}
                <span>
                  {copyAllFlash.saved
                    ? t(lang, "inspectorCopied")
                    : t(lang, "hwCopySpecs")}
                </span>
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={onRefresh}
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
        aria-label={t(lang, "hwTabsAria")}
        className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-line bg-sunken/50 px-4 md:px-5"
      >
        {tabs.map((tab) => {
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
                setSearchQuery("");
              }}
              className={cn(
                "relative inline-flex h-10 shrink-0 items-center gap-2 px-3 text-xs font-medium transition cursor-pointer",
                active ? "text-ink" : "text-ink-muted hover:text-ink-soft",
              )}
            >
              <span>{tab.label}</span>
              {tab.badge !== null && (
                <span
                  className={cn(
                    "rounded-full px-1.5 py-0.5 font-mono text-[11px] leading-none tabular-nums",
                    tab.hasBottleneck
                      ? "bg-warning-soft text-warning"
                      : "bg-raised text-ink-muted",
                  )}
                >
                  {tab.badge}
                </span>
              )}
              {active && (
                <motion.span
                  layoutId="akn-hw-tab"
                  transition={SPRINGS.snappy}
                  className="absolute right-2 bottom-0 left-2 h-[2px] rounded-full bg-accent"
                />
              )}
            </button>
          );
        })}
      </div>

      {/* Body */}
      {loading && !report ? (
        <div className="flex min-h-0 flex-1 items-center justify-center p-6">
          <div className="flex items-center gap-2.5 text-xs text-ink-muted">
            <Loader2 className="size-4 animate-spin" />
            <span>{t(lang, "hwLoadingTitle")}</span>
          </div>
        </div>
      ) : !report ? (
        <div className="flex min-h-0 flex-1 items-center justify-center overflow-y-auto p-6">
          <div className="flex max-w-md flex-col items-center rounded-lg border border-dashed border-line-strong bg-sunken/50 px-8 py-10 text-center">
            <div className="flex size-11 items-center justify-center rounded-full border border-line bg-raised text-ink-muted">
              <Cpu className="size-5" />
            </div>
            <h2 className="mt-4 text-sm font-semibold text-ink">
              {t(lang, "hwEmptyTitle")}
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
              {t(lang, "hwEmptyDesc")}
            </p>
            <Button
              variant="primary"
              size="md"
              className="mt-5"
              onClick={onRefresh}
            >
              <RefreshCw className="size-4" />
              {t(lang, "refresh")}
            </Button>
          </div>
        </div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          {(activeTab === "usb" || activeTab === "pcie") && (
            <div className="flex shrink-0 items-center gap-2 border-b border-line px-4 py-2.5 md:px-5">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-muted" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t(lang, "hwSearchPlaceholder")}
                  aria-label={t(lang, "hwSearchAria")}
                  className="h-8 w-full rounded-md border border-line-strong bg-sunken pr-3 pl-9 text-base sm:text-sm text-ink placeholder:text-ink-muted transition hover:border-white/20 focus:border-accent focus:outline-none coarse:h-10"
                />
              </div>
            </div>
          )}

          <div className="flex min-h-0 flex-1 overflow-hidden">
            {/* Left List */}
            <div className="min-h-0 min-w-0 flex-1 overflow-y-auto divide-y divide-line">
              {activeTab === "usb" &&
                (filteredUsb.length === 0 ? (
                  <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                    <h3 className="text-sm font-semibold text-ink">
                      {t(lang, "hwNoMatchTitle")}
                    </h3>
                    <p className="mt-1 text-xs text-ink-muted">
                      {t(lang, "hwNoMatchDesc")}
                    </p>
                  </div>
                ) : (
                  filteredUsb.map((u) => {
                    const isActive = selectedId === u.id;
                    return (
                      <div
                        key={u.id}
                        onClick={() => {
                          playSound("tick");
                          setSelectedId(u.id);
                        }}
                        className={cn(
                          "flex items-center gap-3.5 px-4 py-3 transition-colors duration-100 cursor-pointer md:px-5",
                          isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                        )}
                      >
                        <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line bg-sunken text-ink-soft">
                          <Usb className="size-4" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-medium text-ink">
                            {u.name}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs text-ink-muted">
                            <span className="truncate">{u.hubName}</span>
                            <span>·</span>
                            <span className="font-mono">Port {u.portNumber}</span>
                            <span>·</span>
                            <span className="font-mono">{u.usbSpec}</span>
                          </div>
                        </div>
                        <div className="shrink-0 text-right tabular-nums">
                          <div className="font-mono text-xs font-medium text-ink">
                            {u.currentSpeed}
                          </div>
                          <div
                            className={cn(
                              "mt-0.5 text-[11px] font-medium",
                              statusColorClass(u.status),
                            )}
                          >
                            {statusLabel(lang, u.status)}
                          </div>
                        </div>
                      </div>
                    );
                  })
                ))}

              {activeTab === "pcie" &&
                (filteredPcie.length === 0 ? (
                  <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
                    <h3 className="text-sm font-semibold text-ink">
                      {t(lang, "hwNoMatchTitle")}
                    </h3>
                    <p className="mt-1 text-xs text-ink-muted">
                      {t(lang, "hwNoMatchDesc")}
                    </p>
                  </div>
                ) : (
                  filteredPcie.map((p) => {
                    const isActive = selectedId === p.id;
                    return (
                      <div
                        key={p.id}
                        onClick={() => {
                          playSound("tick");
                          setSelectedId(p.id);
                        }}
                        className={cn(
                          "flex items-center gap-3.5 px-4 py-3 transition-colors duration-100 cursor-pointer md:px-5",
                          isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                        )}
                      >
                        <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line bg-sunken text-ink-soft">
                          <Cpu className="size-4" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-medium text-ink">
                            {p.name}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs text-ink-muted">
                            <span>{p.deviceClass}</span>
                            {p.location && (
                              <>
                                <span>·</span>
                                <span className="truncate font-mono">
                                  {p.location}
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                        <div className="shrink-0 text-right tabular-nums">
                          <div className="font-mono text-xs font-medium text-ink">
                            {p.currentLinkLabel}
                            {p.currentLinkLabel !== p.maxLinkLabel && (
                              <span className="text-ink-muted">
                                {" "}
                                / {p.maxLinkLabel}
                              </span>
                            )}
                          </div>
                          <div
                            className={cn(
                              "mt-0.5 text-[11px] font-medium",
                              statusColorClass(p.status),
                            )}
                          >
                            {statusLabel(lang, p.status)}
                          </div>
                        </div>
                      </div>
                    );
                  })
                ))}

              {activeTab === "ram" &&
                report.ramSlots.map((slot) => {
                  const isActive = selectedId === slot.id;
                  return (
                    <div
                      key={slot.id}
                      onClick={() => {
                        playSound("tick");
                        setSelectedId(slot.id);
                      }}
                      className={cn(
                        "flex items-center gap-3.5 px-4 py-3 transition-colors duration-100 cursor-pointer md:px-5",
                        isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                        !slot.populated && "opacity-65",
                      )}
                    >
                      <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line bg-sunken text-ink-soft">
                        <MemoryStick className="size-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-mono text-sm font-medium text-ink">
                            {slot.slotLabel}
                          </span>
                          {slot.populated && (
                            <span className="inline-flex h-5 items-center rounded-sm border border-line bg-raised px-1.5 font-mono text-[11px] text-ink-soft">
                              {slot.memoryType}
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 text-xs text-ink-muted">
                          {slot.populated ? (
                            <span>
                              {[
                                slot.manufacturer,
                                slot.partNumber,
                                slot.bankLabel,
                              ]
                                .filter(Boolean)
                                .join(" · ") || slot.memoryType}
                            </span>
                          ) : (
                            <span>{t(lang, "hwSlotEmpty")}</span>
                          )}
                        </div>
                      </div>
                      <div className="shrink-0 text-right tabular-nums">
                        <div className="font-mono text-xs font-medium text-ink">
                          {slot.populated
                            ? `${formatRamCapacity(slot.capacityBytes)}${slot.configuredMtS ? ` · ${slot.configuredMtS} MT/s` : ""}`
                            : "—"}
                        </div>
                        {slot.populated && (
                          <div
                            className={cn(
                              "mt-0.5 text-[11px] font-medium",
                              statusColorClass(slot.status),
                            )}
                          >
                            {statusLabel(lang, slot.status)}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}

              {activeTab === "displays" &&
                report.displays.map((d) => {
                  const isActive = selectedId === d.id;
                  return (
                    <div
                      key={d.id}
                      onClick={() => {
                        playSound("tick");
                        setSelectedId(d.id);
                      }}
                      className={cn(
                        "flex items-center gap-3.5 px-4 py-3 transition-colors duration-100 cursor-pointer md:px-5",
                        isActive ? "bg-accent-soft" : "hover:bg-hover/60",
                      )}
                    >
                      <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-line bg-sunken text-ink-soft">
                        <Monitor className="size-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-sm font-medium text-ink">
                            {d.name}
                          </span>
                          <span className="inline-flex h-5 items-center rounded-sm border border-line bg-raised px-1.5 font-mono text-[11px] text-ink-soft">
                            {d.connector}
                          </span>
                          {d.primary && (
                            <span className="inline-flex h-5 items-center rounded-full bg-chip px-2 text-[11px] text-ink-soft">
                              {t(lang, "hwPrimaryBadge")}
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs text-ink-muted">
                          <span className="truncate">{d.gpuName}</span>
                          {d.bitsPerChannel !== null && (
                            <>
                              <span>·</span>
                              <span className="font-mono">
                                {d.bitsPerChannel}-bit
                              </span>
                            </>
                          )}
                          {d.hdrEnabled && (
                            <>
                              <span>·</span>
                              <span className="font-mono text-ink-soft">HDR</span>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="shrink-0 text-right tabular-nums">
                        <div className="font-mono text-xs font-medium text-ink">
                          {d.width}×{d.height} ·{" "}
                          <span
                            className={
                              d.maxHz > d.currentHz + 1
                                ? "text-warning"
                                : "text-ink"
                            }
                          >
                            {d.currentHz} Hz
                          </span>
                        </div>
                        <div
                          className={cn(
                            "mt-0.5 text-[11px] font-medium",
                            statusColorClass(d.status),
                          )}
                        >
                          {statusLabel(lang, d.status)}
                        </div>
                      </div>
                    </div>
                  );
                })}
            </div>

            {/* Right 360px Inspector */}
            <aside className="hidden lg:flex w-[360px] shrink-0 flex-col border-l border-line bg-panel">
              <HardwareInspectorPanel
                selected={selectedItem}
                lang={lang}
                onCopySummary={(txt) =>
                  onCopyText(txt, t(lang, "inspectorCopied"))
                }
                onClose={() => {
                  setSelectedId(null);
                }}
              />
            </aside>
          </div>
        </div>
      )}
    </div>
  );
}
