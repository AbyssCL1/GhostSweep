import { useEffect, useMemo, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { AnimatePresence, motion } from "motion/react";
import {
  Activity,
  CheckSquare,
  Cpu,
  Database,
  Disc3,
  Download,
  FileClock,
  Flame,
  Folder,
  Gauge,
  Globe,
  HardDrive,
  History,
  LayoutGrid,
  Moon,
  PackageMinus,
  Power,
  Radar,
  Save,
  Search,
  Settings,
  Sparkles,
  Sun,
  Volume2,
  VolumeX,
  XCircle,
} from "lucide-react";
import { t } from "../../lib/i18n";
import { backdropVariants, popVariants } from "../../lib/motion";
import { useUiStore } from "../../stores/uiStore";
import type { CategoryFilter } from "../../stores/uiStore";

interface CommandAction {
  id: string;
  label: string;
  group: string;
  shortcut?: string;
  icon: typeof Radar;
  run: () => void;
}

interface CommandPaletteProps {
  onRunScan: () => void;
  onRunAudit: () => void;
  onCheckUpdates: () => void;
  onSelectAllJunk: () => void;
  hasReport: boolean;
}

export function CommandPalette({
  onRunScan,
  onRunAudit,
  onCheckUpdates,
  onSelectAllJunk,
  hasReport,
}: CommandPaletteProps) {
  const open = useUiStore((s) => s.commandPaletteOpen);
  const setOpen = useUiStore((s) => s.setCommandPaletteOpen);
  const setActiveSection = useUiStore((s) => s.setActiveSection);
  const setCategoryFilter = useUiStore((s) => s.setCategoryFilter);
  const clearSelection = useUiStore((s) => s.clearSelection);
  const soundEnabled = useUiStore((s) => s.soundEnabled);
  const toggleSound = useUiStore((s) => s.toggleSound);
  const resolvedTheme = useUiStore((s) => s.resolvedTheme);
  const setTheme = useUiStore((s) => s.setTheme);
  const lang = useUiStore((s) => s.resolvedLanguage);
  const setLanguage = useUiStore((s) => s.setLanguage);
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);

  const [query, setQuery] = useState("");
  const [highlight, setHighlight] = useState(0);

  // Global Ctrl+K / Cmd+K listener
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(!open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, setOpen]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setHighlight(0);
    }
  }, [open]);

  const actions: CommandAction[] = useMemo(() => {
    const goCat = (cat: CategoryFilter) => {
      setCategoryFilter(cat);
      setOpen(false);
    };

    const gActions = t(lang, "cmdGroupActions");
    const gModules = t(lang, "cmdGroupModules");
    const gPrefs = t(lang, "cmdGroupPreferences");
    const gNav = t(lang, "cmdGroupNavigation");

    const list: CommandAction[] = [
      {
        id: "scan",
        label: t(lang, "cmdStartDeepScan"),
        group: gActions,
        shortcut: "Enter",
        icon: Radar,
        run: () => {
          setOpen(false);
          onRunScan();
        },
      },
      {
        id: "run-audit",
        label: t(lang, "cmdRunAudit"),
        group: gActions,
        icon: Gauge,
        run: () => {
          setOpen(false);
          onRunAudit();
        },
      },
      {
        id: "open-uninstaller",
        label: t(lang, "cmdOpenUninstaller"),
        group: gModules,
        icon: PackageMinus,
        run: () => {
          setActiveSection("uninstaller");
          setOpen(false);
        },
      },
      {
        id: "open-storage",
        label: t(lang, "cmdOpenStorage"),
        group: gModules,
        icon: HardDrive,
        run: () => {
          setActiveSection("storage");
          setOpen(false);
        },
      },
      {
        id: "open-startup",
        label: t(lang, "cmdOpenStartup"),
        group: gModules,
        icon: Power,
        run: () => {
          setActiveSection("startup");
          setOpen(false);
        },
      },
      {
        id: "open-crashes",
        label: t(lang, "cmdOpenCrashes"),
        group: gModules,
        icon: Activity,
        run: () => {
          setActiveSection("crashes");
          setOpen(false);
        },
      },
      {
        id: "open-upscaler",
        label: t(lang, "cmdOpenUpscaler"),
        group: gModules,
        icon: Sparkles,
        run: () => {
          setActiveSection("upscaler");
          setOpen(false);
        },
      },
      {
        id: "open-disks",
        label: t(lang, "cmdOpenDisks"),
        group: gModules,
        icon: Disc3,
        run: () => {
          setActiveSection("disks");
          setOpen(false);
        },
      },
      {
        id: "open-hardware",
        label: t(lang, "cmdOpenHardware"),
        group: gModules,
        icon: Cpu,
        run: () => {
          setActiveSection("hardware");
          setOpen(false);
        },
      },
      {
        id: "open-audit",
        label: t(lang, "cmdOpenAudit"),
        group: gModules,
        icon: Gauge,
        run: () => {
          setActiveSection("audit");
          setOpen(false);
        },
      },
      {
        id: "open-history",
        label: t(lang, "cmdOpenHistory"),
        group: gModules,
        icon: History,
        run: () => {
          setActiveSection("history");
          setOpen(false);
        },
      },
      {
        id: "open-settings",
        label: t(lang, "cmdOpenSettings"),
        group: gPrefs,
        shortcut: "Ctrl ,",
        icon: Settings,
        run: () => {
          setOpen(false);
          setSettingsOpen(true);
        },
      },
      {
        id: "check-updates",
        label: t(lang, "cmdCheckUpdates"),
        group: gPrefs,
        icon: Download,
        run: () => {
          setOpen(false);
          onCheckUpdates();
        },
      },
      {
        id: "sound",
        label: soundEnabled ? t(lang, "cmdMuteSound") : t(lang, "cmdEnableSound"),
        group: gPrefs,
        icon: soundEnabled ? VolumeX : Volume2,
        run: () => {
          toggleSound();
          setOpen(false);
        },
      },
      {
        id: "theme",
        label:
          resolvedTheme === "dark"
            ? t(lang, "cmdSwitchLight")
            : t(lang, "cmdSwitchDark"),
        group: gPrefs,
        icon: resolvedTheme === "dark" ? Sun : Moon,
        run: () => {
          setTheme(resolvedTheme === "dark" ? "light" : "dark");
          setOpen(false);
        },
      },
      {
        id: "language",
        label: lang === "en" ? t(lang, "cmdSwitchEs") : t(lang, "cmdSwitchEn"),
        group: gPrefs,
        icon: Globe,
        run: () => {
          setLanguage(lang === "en" ? "es" : "en");
          setOpen(false);
        },
      },
      {
        id: "cat-all",
        label: t(lang, "cmdViewAll"),
        group: gNav,
        icon: LayoutGrid,
        run: () => goCat("all"),
      },
      {
        id: "cat-folder",
        label: t(lang, "cmdGoFolders"),
        group: gNav,
        icon: Folder,
        run: () => goCat("folder"),
      },
      {
        id: "cat-saves",
        label: t(lang, "cmdGoSaves"),
        group: gNav,
        icon: Save,
        run: () => goCat("saves"),
      },
      {
        id: "cat-temp",
        label: t(lang, "cmdGoTemp"),
        group: gNav,
        icon: FileClock,
        run: () => goCat("temp"),
      },
      {
        id: "cat-registry",
        label: t(lang, "cmdGoRegistry"),
        group: gNav,
        icon: Database,
        run: () => goCat("registry"),
      },
      {
        id: "cat-firewall",
        label: t(lang, "cmdGoFirewall"),
        group: gNav,
        icon: Flame,
        run: () => goCat("firewall"),
      },
    ];

    if (hasReport) {
      list.splice(
        1,
        0,
        {
          id: "select-junk",
          label: t(lang, "cmdSelectAllJunk"),
          group: gActions,
          icon: CheckSquare,
          run: () => {
            onSelectAllJunk();
            setOpen(false);
          },
        },
        {
          id: "clear-selection",
          label: t(lang, "cmdClearSelection"),
          group: gActions,
          icon: XCircle,
          run: () => {
            clearSelection();
            setOpen(false);
          },
        },
      );
    }

    return list;
  }, [
    hasReport,
    soundEnabled,
    resolvedTheme,
    lang,
    onRunScan,
    onRunAudit,
    onCheckUpdates,
    onSelectAllJunk,
    setActiveSection,
    setCategoryFilter,
    clearSelection,
    toggleSound,
    setTheme,
    setLanguage,
    setSettingsOpen,
    setOpen,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter((a) =>
      `${a.label} ${a.group}`.toLowerCase().includes(q),
    );
  }, [actions, query]);

  const clampedHighlight = Math.min(
    highlight,
    Math.max(0, filtered.length - 1),
  );

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setHighlight((h) => (filtered.length > 0 ? (h + 1) % filtered.length : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setHighlight((h) =>
        filtered.length > 0 ? (h - 1 + filtered.length) % filtered.length : 0,
      );
    } else if (e.key === "Enter") {
      e.preventDefault();
      const target = filtered[clampedHighlight];
      if (target) target.run();
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <AnimatePresence>
        {open && (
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
                className="fixed top-1/2 left-1/2 z-50 w-[min(33rem,100vw-2rem)] -translate-x-1/2 -translate-y-1/2 overflow-hidden rounded-lg border border-line bg-panel shadow-[var(--shadow-pop)]"
              >
                <Dialog.Title className="sr-only">
                  {t(lang, "cmdPaletteTitle")}
                </Dialog.Title>
                <Dialog.Description className="sr-only">
                  {t(lang, "cmdPaletteDesc")}
                </Dialog.Description>

                <div className="flex items-center gap-2.5 border-b border-line bg-sunken px-3.5 py-2.5">
                  <Search className="size-4 shrink-0 text-ink-muted" />
                  <input
                    autoFocus
                    type="text"
                    value={query}
                    onChange={(e) => {
                      setQuery(e.target.value);
                      setHighlight(0);
                    }}
                    onKeyDown={handleKeyDown}
                    placeholder={t(lang, "cmdSearchPlaceholder")}
                    aria-label={t(lang, "cmdSearchAria")}
                    className="w-full bg-transparent text-base sm:text-sm text-ink placeholder:text-ink-muted focus:outline-none"
                  />
                  <kbd className="inline-flex h-6 min-w-6 items-center justify-center rounded-sm border border-line-strong bg-raised px-1.5 font-mono text-xs text-ink-muted">
                    Esc
                  </kbd>
                </div>

                <div className="max-h-72 overflow-y-auto p-1.5">
                  {filtered.length === 0 ? (
                    <div className="py-8 text-center text-xs text-ink-muted">
                      {t(lang, "cmdNoResults")} &ldquo;{query}&rdquo;.
                    </div>
                  ) : (
                    filtered.map((action, idx) => {
                      const Icon = action.icon;
                      const isActive = idx === clampedHighlight;
                      return (
                        <button
                          key={action.id}
                          type="button"
                          onMouseEnter={() => setHighlight(idx)}
                          onClick={action.run}
                          className={`flex h-9 w-full items-center justify-between gap-3 rounded-sm px-2.5 text-sm transition cursor-pointer ${
                            isActive
                              ? "bg-hover text-ink"
                              : "text-ink-soft hover:bg-hover/60 hover:text-ink"
                          }`}
                        >
                          <span className="flex items-center gap-2.5 min-w-0">
                            <Icon className="size-4 shrink-0 text-ink-muted" />
                            <span className="truncate">{action.label}</span>
                          </span>
                          <span className="text-xs text-ink-muted shrink-0">
                            {action.group}
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>
              </motion.div>
            </Dialog.Content>
          </Dialog.Portal>
        )}
      </AnimatePresence>
    </Dialog.Root>
  );
}
