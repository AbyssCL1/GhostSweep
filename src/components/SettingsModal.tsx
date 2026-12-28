import { useEffect, useMemo, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { AnimatePresence, motion } from "motion/react";
import {
  Check,
  CheckCircle2,
  Download,
  ExternalLink,
  FolderOpen,
  Loader2,
  Monitor,
  Moon,
  PackageMinus,
  Palette,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  Sun,
  Volume2,
  VolumeX,
  X,
} from "lucide-react";
import { cn } from "../lib/hooks";
import { t } from "../lib/i18n";
import type { ResolvedLanguage, TranslationKey } from "../lib/i18n";
import { backdropVariants, EASINGS, SPRINGS } from "../lib/motion";
import { playSound } from "../lib/sound";
import { useUiStore } from "../stores/uiStore";
import type {
  SettingsTab,
  ThemePreference,
  ThemeTransitionOrigin,
} from "../stores/uiStore";
import type { UpdateCheckResult, UserExclusion } from "../types/forensics";
import { Button } from "./ui/Button";

interface SettingsModalProps {
  exclusions: UserExclusion[];
  updateInfo: UpdateCheckResult | null;
  checkingUpdate: boolean;
  onCheckUpdates: () => void;
  onOpenUpdateModal: () => void;
  onOpenGithubUrl: (url: string) => void;
  onRemoveExclusion: (id: string) => void;
  onOpenBackupsRoot: () => void;
}

const APP_VERSION = "GhostSweep v0.1.0";

interface NavItem {
  id: SettingsTab;
  group: "app" | "safety";
  labelKey: TranslationKey;
  icon: typeof Palette;
  keywords: string;
}

const NAV_ITEMS: readonly NavItem[] = [
  {
    id: "appearance",
    group: "app",
    labelKey: "settingsTabAppearance",
    icon: Palette,
    keywords:
      "appearance apariencia theme tema dark oscuro light claro system sistema language idioma english ingles spanish español",
  },
  {
    id: "audio",
    group: "app",
    labelKey: "settingsTabAudio",
    icon: Volume2,
    keywords:
      "audio sound sonido sounds efectos effects mute silenciar volume volumen feedback",
  },
  {
    id: "uninstaller",
    group: "app",
    labelKey: "settingsTabUninstaller",
    icon: PackageMinus,
    keywords:
      "uninstaller desinstalador silent silencioso confirm confirmar sweep leftovers restos auto msi win32",
  },
  {
    id: "updates",
    group: "app",
    labelKey: "settingsTabUpdates",
    icon: Download,
    keywords:
      "updates actualizaciones github release version check buscar auto descargar portable",
  },
  {
    id: "safety",
    group: "safety",
    labelKey: "settingsTabSafety",
    icon: ShieldCheck,
    keywords:
      "safety seguridad backups respaldos reg registry registro ignored ignorados exclusions exclusiones restore restaurar folder carpeta",
  },
];

function SettingSwitch({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-6 w-10 shrink-0 items-center rounded-full border p-0.5 transition-colors duration-150 cursor-pointer",
        checked
          ? "border-accent bg-accent justify-end"
          : "border-line-strong bg-sunken hover:bg-hover justify-start",
      )}
    >
      <motion.span
        layout
        transition={SPRINGS.snappy}
        className={cn(
          "block size-4 rounded-full",
          checked ? "bg-accent-ink" : "bg-ink-muted",
        )}
      />
    </button>
  );
}

function SettingRow({
  title,
  description,
  control,
  stackOnMobile = false,
}: {
  title: string;
  description?: string;
  control: React.ReactNode;
  stackOnMobile?: boolean;
}) {
  return (
    <div
      className={cn(
        "flex justify-between gap-4 py-3 sm:items-center sm:gap-6",
        stackOnMobile
          ? "flex-col items-stretch sm:flex-row"
          : "flex-row items-center",
      )}
    >
      <div className="min-w-0">
        <div className="text-sm font-medium text-ink">{title}</div>
        {description && (
          <p className="mt-0.5 text-xs leading-relaxed text-ink-muted">
            {description}
          </p>
        )}
      </div>
      <div className="shrink-0">{control}</div>
    </div>
  );
}

function ThemePreviewSwatch({ variant }: { variant: ThemePreference }) {
  if (variant === "system") {
    return (
      <div className="relative h-14 w-full overflow-hidden rounded-md border border-line-strong">
        <div className="absolute inset-y-0 left-0 w-1/2 bg-[#0a0a0a] p-2">
          <div className="flex items-center gap-1">
            <span className="size-1.5 rounded-full bg-white/25" />
            <span className="h-1.5 w-6 rounded-full bg-white/20" />
          </div>
          <div className="mt-2 space-y-1">
            <div className="h-1.5 w-9 rounded-full bg-white/30" />
            <div className="h-1.5 w-6 rounded-full bg-white/12" />
          </div>
        </div>
        <div className="absolute inset-y-0 right-0 w-1/2 border-l border-black/10 bg-[#f3f4f6] p-2">
          <div className="flex items-center gap-1">
            <span className="size-1.5 rounded-full bg-slate-900/25" />
            <span className="h-1.5 w-6 rounded-full bg-slate-900/20" />
          </div>
          <div className="mt-2 space-y-1">
            <div className="h-1.5 w-9 rounded-full bg-slate-900/30" />
            <div className="h-1.5 w-6 rounded-full bg-slate-900/12" />
          </div>
        </div>
      </div>
    );
  }

  const isLight = variant === "light";
  return (
    <div
      className={cn(
        "relative h-14 w-full overflow-hidden rounded-md border p-2",
        isLight
          ? "border-slate-900/15 bg-[#eceef1]"
          : "border-white/10 bg-[#050505]",
      )}
    >
      <div className="flex h-full gap-1.5">
        <div
          className={cn(
            "w-3.5 shrink-0 rounded-[3px] flex flex-col items-center gap-1 py-1",
            isLight ? "bg-[#e1e4e9]" : "bg-[#111111]",
          )}
        >
          <span
            className={cn(
              "size-1.5 rounded-full",
              isLight ? "bg-slate-800/60" : "bg-white/60",
            )}
          />
          <span
            className={cn(
              "size-1.5 rounded-full",
              isLight ? "bg-slate-800/20" : "bg-white/20",
            )}
          />
        </div>
        <div
          className={cn(
            "flex-1 rounded-[4px] border p-1.5",
            isLight
              ? "border-slate-900/10 bg-white"
              : "border-white/8 bg-[#0e0e0e]",
          )}
        >
          <div
            className={cn(
              "h-1.5 w-10 rounded-full",
              isLight ? "bg-slate-900/65" : "bg-white/65",
            )}
          />
          <div
            className={cn(
              "mt-1.5 h-1.5 w-16 rounded-full",
              isLight ? "bg-slate-900/18" : "bg-white/18",
            )}
          />
          <div
            className={cn(
              "mt-1 h-1.5 w-12 rounded-full",
              isLight ? "bg-slate-900/12" : "bg-white/12",
            )}
          />
        </div>
      </div>
    </div>
  );
}

function getClickOrigin(
  e: React.MouseEvent<HTMLElement>,
): ThemeTransitionOrigin {
  if (e.clientX > 0 || e.clientY > 0) {
    return { x: e.clientX, y: e.clientY };
  }
  const rect = e.currentTarget.getBoundingClientRect();
  return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
}

export function SettingsModal({
  exclusions,
  updateInfo,
  checkingUpdate,
  onCheckUpdates,
  onOpenUpdateModal,
  onOpenGithubUrl,
  onRemoveExclusion,
  onOpenBackupsRoot,
}: SettingsModalProps) {
  const open = useUiStore((s) => s.settingsOpen);
  const setOpen = useUiStore((s) => s.setSettingsOpen);
  const activeTab = useUiStore((s) => s.settingsTab);
  const setActiveTab = useUiStore((s) => s.setSettingsTab);

  const soundEnabled = useUiStore((s) => s.soundEnabled);
  const soundVolume = useUiStore((s) => s.soundVolume);
  const globalSilentUninstall = useUiStore((s) => s.globalSilentUninstall);
  const confirmBeforeUninstall = useUiStore((s) => s.confirmBeforeUninstall);
  const autoSweepAfterUninstall = useUiStore((s) => s.autoSweepAfterUninstall);
  const autoCheckUpdates = useUiStore((s) => s.autoCheckUpdates);
  const theme = useUiStore((s) => s.theme);
  const lang = useUiStore((s) => s.resolvedLanguage);

  const toggleSound = useUiStore((s) => s.toggleSound);
  const setSoundVolume = useUiStore((s) => s.setSoundVolume);
  const setGlobalSilentUninstall = useUiStore(
    (s) => s.setGlobalSilentUninstall,
  );
  const setConfirmBeforeUninstall = useUiStore(
    (s) => s.setConfirmBeforeUninstall,
  );
  const setAutoSweepAfterUninstall = useUiStore(
    (s) => s.setAutoSweepAfterUninstall,
  );
  const setAutoCheckUpdates = useUiStore((s) => s.setAutoCheckUpdates);
  const setTheme = useUiStore((s) => s.setTheme);
  const setLanguage = useUiStore((s) => s.setLanguage);

  const [search, setSearch] = useState("");

  useEffect(() => {
    if (!open) setSearch("");
  }, [open]);

  const filteredNavItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return NAV_ITEMS;
    return NAV_ITEMS.filter(
      (item) =>
        t(lang, item.labelKey).toLowerCase().includes(q) ||
        item.keywords.includes(q),
    );
  }, [search, lang]);

  const filteredAppItems = useMemo(
    () => filteredNavItems.filter((item) => item.group === "app"),
    [filteredNavItems],
  );
  const filteredSafetyItems = useMemo(
    () => filteredNavItems.filter((item) => item.group === "safety"),
    [filteredNavItems],
  );

  // If search filters out the current tab, jump to the first matching tab
  useEffect(() => {
    if (
      search.trim().length > 0 &&
      filteredNavItems.length > 0 &&
      !filteredNavItems.some((item) => item.id === activeTab)
    ) {
      setActiveTab(filteredNavItems[0]!.id);
    }
  }, [search, filteredNavItems, activeTab, setActiveTab]);

  const activeNav =
    NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0]!;

  const themeOptions: {
    id: ThemePreference;
    label: string;
    icon: typeof Monitor;
  }[] = [
    {
      id: "system",
      label: t(lang, "themeSystemShort"),
      icon: Monitor,
    },
    {
      id: "dark",
      label: t(lang, "themeDark"),
      icon: Moon,
    },
    {
      id: "light",
      label: t(lang, "themeLight"),
      icon: Sun,
    },
  ];

  const languageOptions: {
    id: ResolvedLanguage;
    primary: string;
    secondary: string;
  }[] = [
    {
      id: "en",
      primary: t(lang, "languageEnglishName"),
      secondary: t(lang, "languageEnglishNative"),
    },
    {
      id: "es",
      primary: t(lang, "languageSpanishName"),
      secondary: t(lang, "languageSpanishNative"),
    },
  ];

  return (
    <Dialog.Root open={open} onOpenChange={(next) => setOpen(next)}>
      <AnimatePresence>
        {open && (
          <Dialog.Portal forceMount>
            <Dialog.Overlay asChild>
              <motion.div
                variants={backdropVariants}
                initial="initial"
                animate="animate"
                exit="exit"
                className="fixed inset-0 z-50 bg-overlay backdrop-blur-[2px]"
              />
            </Dialog.Overlay>

            <Dialog.Content asChild>
              <motion.div
                initial={{ opacity: 0, scale: 0.96, y: 8 }}
                animate={{
                  opacity: 1,
                  scale: 1,
                  y: 0,
                  transition: SPRINGS.smooth,
                }}
                exit={{
                  opacity: 0,
                  scale: 0.97,
                  y: 6,
                  transition: { duration: 0.14, ease: EASINGS.in },
                }}
                className="fixed top-1/2 left-1/2 z-50 flex h-[min(620px,calc(100dvh-2.5rem))] w-[min(860px,calc(100vw-1.5rem))] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-xl border border-line-strong bg-panel shadow-[var(--shadow-pop)] focus:outline-none sm:flex-row"
              >
                <Dialog.Title className="sr-only">
                  {t(lang, "settingsTitle")}
                </Dialog.Title>
                <Dialog.Description className="sr-only">
                  {t(lang, "settingsTitle")}
                </Dialog.Description>

                {/* ===========================================================
                    LEFT SIDEBAR (Discord-style search + categorized nav + version)
                   =========================================================== */}
                <aside className="flex shrink-0 flex-col border-b border-line bg-sunken sm:w-[228px] sm:border-r sm:border-b-0">
                  {/* Mobile top strip (< 640px) */}
                  <div className="flex items-center justify-between gap-2 px-3 pt-3 pb-2 sm:hidden">
                    <span className="text-sm font-semibold text-ink">
                      {t(lang, "settingsTitle")}
                    </span>
                    <button
                      type="button"
                      onClick={() => setOpen(false)}
                      aria-label={t(lang, "settingsCloseAria")}
                      className="flex size-8 items-center justify-center rounded-md text-ink-muted transition-colors hover:bg-hover hover:text-ink active:scale-[0.94] cursor-pointer"
                    >
                      <X className="size-4" />
                    </button>
                  </div>

                  {/* Mobile wrapped tab bar */}
                  <div className="flex flex-wrap items-center gap-1 px-3 pb-2.5 sm:hidden">
                    {NAV_ITEMS.map((item) => {
                      const Icon = item.icon;
                      const isActive = activeTab === item.id;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => setActiveTab(item.id)}
                          className={cn(
                            "inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md px-2 text-[11px] font-medium transition cursor-pointer",
                            isActive
                              ? "bg-hover text-ink"
                              : "text-ink-muted hover:text-ink",
                          )}
                        >
                          <Icon className="size-3.5" />
                          <span>{t(lang, item.labelKey)}</span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Desktop sidebar (>= 640px) */}
                  <div className="hidden min-h-0 flex-1 flex-col overflow-y-auto p-3 sm:flex">
                    {/* Discord-style Search input above APP SETTINGS */}
                    <div className="relative mb-3">
                      <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-ink-muted" />
                      <input
                        type="text"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                        placeholder={t(lang, "settingsSearchPlaceholder")}
                        aria-label={t(lang, "settingsSearchPlaceholder")}
                        className="h-8 w-full rounded-md border border-line bg-panel pl-8 pr-7 text-xs text-ink placeholder:text-ink-muted transition-colors focus:border-line-strong focus:outline-none"
                      />
                      {search && (
                        <button
                          type="button"
                          onClick={() => setSearch("")}
                          aria-label={t(lang, "settingsClearSearch")}
                          className="absolute top-1/2 right-1.5 flex size-5 -translate-y-1/2 items-center justify-center rounded-sm text-ink-muted transition-colors hover:bg-hover hover:text-ink cursor-pointer"
                        >
                          <X className="size-3" />
                        </button>
                      )}
                    </div>

                    <motion.div
                      key={lang}
                      initial={{ opacity: 0.4, y: 2 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.16, ease: EASINGS.out }}
                      className="flex flex-1 flex-col"
                    >
                      {filteredNavItems.length === 0 ? (
                        <div className="px-2.5 py-6 text-center text-xs text-ink-muted">
                          {t(lang, "settingsSearchNoResults")}
                        </div>
                      ) : (
                        <>
                          {filteredAppItems.length > 0 && (
                            <>
                              <div className="px-2.5 pt-1 pb-1.5 text-[11px] font-semibold uppercase tracking-[0.06em] text-ink-muted">
                                {t(lang, "settingsGroupApp")}
                              </div>
                              <nav
                                aria-label={t(lang, "settingsGroupApp")}
                                className="flex flex-col gap-0.5"
                              >
                                {filteredAppItems.map((item) => {
                                  const Icon = item.icon;
                                  const isActive = activeTab === item.id;
                                  return (
                                    <button
                                      key={item.id}
                                      type="button"
                                      onClick={() => setActiveTab(item.id)}
                                      aria-current={isActive ? "page" : undefined}
                                      className={cn(
                                        "relative flex h-9 w-full items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors cursor-pointer",
                                        isActive
                                          ? "text-ink"
                                          : "text-ink-soft hover:bg-hover/50 hover:text-ink",
                                      )}
                                    >
                                      {isActive && (
                                        <motion.span
                                          layoutId="settings-modal-nav"
                                          transition={SPRINGS.snappy}
                                          className="absolute inset-0 rounded-md bg-hover"
                                        />
                                      )}
                                      <Icon className="relative z-10 size-4 shrink-0 text-ink-muted" />
                                      <span className="relative z-10 truncate">
                                        {t(lang, item.labelKey)}
                                      </span>
                                    </button>
                                  );
                                })}
                              </nav>
                            </>
                          )}

                          {filteredAppItems.length > 0 &&
                            filteredSafetyItems.length > 0 && (
                              <div className="mx-2 my-3 h-px bg-line" />
                            )}

                          {filteredSafetyItems.length > 0 && (
                            <>
                              <div className="px-2.5 pb-1.5 text-[11px] font-semibold uppercase tracking-[0.06em] text-ink-muted">
                                {t(lang, "settingsGroupSafety")}
                              </div>
                              <nav
                                aria-label={t(lang, "settingsGroupSafety")}
                                className="flex flex-col gap-0.5"
                              >
                                {filteredSafetyItems.map((item) => {
                                  const Icon = item.icon;
                                  const isActive = activeTab === item.id;
                                  return (
                                    <button
                                      key={item.id}
                                      type="button"
                                      onClick={() => setActiveTab(item.id)}
                                      aria-current={isActive ? "page" : undefined}
                                      className={cn(
                                        "relative flex h-9 w-full items-center justify-between gap-2 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors cursor-pointer",
                                        isActive
                                          ? "text-ink"
                                          : "text-ink-soft hover:bg-hover/50 hover:text-ink",
                                      )}
                                    >
                                      {isActive && (
                                        <motion.span
                                          layoutId="settings-modal-nav"
                                          transition={SPRINGS.snappy}
                                          className="absolute inset-0 rounded-md bg-hover"
                                        />
                                      )}
                                      <span className="relative z-10 flex min-w-0 items-center gap-2.5">
                                        <Icon className="size-4 shrink-0 text-ink-muted" />
                                        <span className="truncate">
                                          {t(lang, item.labelKey)}
                                        </span>
                                      </span>
                                      {exclusions.length > 0 && (
                                        <span className="relative z-10 rounded-full bg-chip px-1.5 py-0.5 font-mono text-[10px] text-ink-muted tabular-nums">
                                          {exclusions.length}
                                        </span>
                                      )}
                                    </button>
                                  );
                                })}
                              </nav>
                            </>
                          )}
                        </>
                      )}

                      {/* Clean version footer (no divider line above) */}
                      <div className="mt-auto pt-4 px-2.5">
                        <div className="font-mono text-[11px] text-ink-muted select-text">
                          {APP_VERSION}
                        </div>
                      </div>
                    </motion.div>
                  </div>
                </aside>

                {/* ===========================================================
                    RIGHT CONTENT PANE
                   =========================================================== */}
                <div className="flex min-h-0 min-w-0 flex-1 flex-col bg-panel">
                  {/* Pane Header */}
                  <div className="flex shrink-0 items-center justify-between gap-4 px-6 pt-5 pb-3">
                    <motion.h2
                      key={`${activeTab}-${lang}`}
                      initial={{ opacity: 0, y: 4 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.16, ease: EASINGS.out }}
                      className="text-base font-semibold tracking-tight text-ink"
                    >
                      {t(lang, activeNav.labelKey)}
                    </motion.h2>

                    {/* Clean borderless rounded-square close button (hover fill only) */}
                    <button
                      type="button"
                      onClick={() => setOpen(false)}
                      aria-label={t(lang, "settingsCloseAria")}
                      className="hidden sm:flex size-8 shrink-0 items-center justify-center rounded-md text-ink-muted transition-colors hover:bg-hover hover:text-ink active:scale-[0.94] cursor-pointer"
                    >
                      <X className="size-4" />
                    </button>
                  </div>

                  {/* Animated Scrollable Settings Body */}
                  <div className="min-h-0 flex-1 overflow-y-auto px-6 pb-6">
                    <AnimatePresence mode="wait" initial={false}>
                      <motion.div
                        key={activeTab}
                        initial={{ opacity: 0, y: 6 }}
                        animate={{
                          opacity: 1,
                          y: 0,
                          transition: { duration: 0.16, ease: EASINGS.out },
                        }}
                        exit={{
                          opacity: 0,
                          y: -4,
                          transition: { duration: 0.1, ease: EASINGS.in },
                        }}
                      >
                        <motion.div
                          key={lang}
                          initial={{ opacity: 0.25, y: 4 }}
                          animate={{
                            opacity: 1,
                            y: 0,
                            transition: { duration: 0.22, ease: EASINGS.out },
                          }}
                        >
                          {activeTab === "appearance" && (
                            <div>
                              {/* Theme visual swatch picker */}
                              <div>
                                <h3 className="text-xs font-semibold uppercase tracking-[0.06em] text-ink-muted">
                                  {t(lang, "appearanceThemeHeading")}
                                </h3>

                                <div
                                  role="radiogroup"
                                  aria-label={t(lang, "appearanceThemeHeading")}
                                  className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3"
                                >
                                  {themeOptions.map((opt) => {
                                    const Icon = opt.icon;
                                    const selected = theme === opt.id;
                                    return (
                                      <button
                                        key={opt.id}
                                        type="button"
                                        role="radio"
                                        aria-checked={selected}
                                        onClick={(e) =>
                                          setTheme(opt.id, getClickOrigin(e))
                                        }
                                        className={cn(
                                          "group relative flex flex-col gap-2.5 rounded-lg border p-2.5 text-left transition-colors active:scale-[0.985] cursor-pointer",
                                          selected
                                            ? "border-accent bg-raised"
                                            : "border-line bg-sunken/70 hover:border-line-strong hover:bg-raised/60",
                                        )}
                                      >
                                        <ThemePreviewSwatch variant={opt.id} />

                                        <div className="flex items-center justify-between gap-2 px-0.5">
                                          <div className="flex min-w-0 items-center gap-1.5 text-xs font-medium text-ink">
                                            <Icon className="size-3.5 shrink-0 text-ink-muted" />
                                            <span className="truncate">
                                              {opt.label}
                                            </span>
                                          </div>

                                          <AnimatePresence initial={false}>
                                            {selected && (
                                              <motion.span
                                                initial={{
                                                  scale: 0.4,
                                                  opacity: 0,
                                                }}
                                                animate={{
                                                  scale: 1,
                                                  opacity: 1,
                                                  transition: SPRINGS.bouncy,
                                                }}
                                                exit={{
                                                  scale: 0.4,
                                                  opacity: 0,
                                                }}
                                                className="flex size-5 shrink-0 items-center justify-center rounded-full bg-accent text-accent-ink"
                                              >
                                                <Check className="size-3 stroke-[2.5]" />
                                              </motion.span>
                                            )}
                                          </AnimatePresence>
                                        </div>
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>

                              {/* Section divider between distinct Theme & Language sections */}
                              <div className="my-6 h-px bg-line" />

                              {/* Language radio rows (defaults to Windows language automatically) */}
                              <div>
                                <h3 className="text-xs font-semibold uppercase tracking-[0.06em] text-ink-muted">
                                  {t(lang, "appearanceLanguageHeading")}
                                </h3>

                                <div
                                  role="radiogroup"
                                  aria-label={t(
                                    lang,
                                    "appearanceLanguageHeading",
                                  )}
                                  className="mt-3 flex flex-col gap-1.5"
                                >
                                  {languageOptions.map((opt) => {
                                    const selected = lang === opt.id;
                                    return (
                                      <button
                                        key={opt.id}
                                        type="button"
                                        role="radio"
                                        aria-checked={selected}
                                        onClick={() => setLanguage(opt.id)}
                                        className={cn(
                                          "flex w-full items-center gap-3 rounded-lg border px-3.5 py-2.5 text-left transition-colors active:scale-[0.99] cursor-pointer",
                                          selected
                                            ? "border-line-strong bg-raised"
                                            : "border-transparent bg-sunken/70 hover:bg-hover/60",
                                        )}
                                      >
                                        <span
                                          className={cn(
                                            "flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors",
                                            selected
                                              ? "border-accent"
                                              : "border-line-strong",
                                          )}
                                        >
                                          <AnimatePresence initial={false}>
                                            {selected && (
                                              <motion.span
                                                initial={{ scale: 0 }}
                                                animate={{
                                                  scale: 1,
                                                  transition: SPRINGS.bouncy,
                                                }}
                                                exit={{ scale: 0 }}
                                                className="size-2 rounded-full bg-accent"
                                              />
                                            )}
                                          </AnimatePresence>
                                        </span>
                                        <div className="min-w-0">
                                          <div className="text-sm font-medium text-ink">
                                            {opt.primary}
                                          </div>
                                          <div className="text-xs text-ink-muted">
                                            {opt.secondary}
                                          </div>
                                        </div>
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>
                            </div>
                          )}

                          {activeTab === "audio" && (
                            <div className="space-y-1">
                              <SettingRow
                                title={t(lang, "soundEffectsLabel")}
                                description={t(lang, "soundEffectsDesc")}
                                control={
                                  <SettingSwitch
                                    checked={soundEnabled}
                                    onChange={() => toggleSound()}
                                    label={t(lang, "soundEffectsLabel")}
                                  />
                                }
                              />

                              <SettingRow
                                title={t(lang, "soundVolumeLabel")}
                                description={t(lang, "soundVolumeDesc")}
                                stackOnMobile
                                control={
                                  <div className="flex items-center gap-3">
                                    {soundEnabled && soundVolume > 0 ? (
                                      <Volume2 className="size-4 text-ink-muted" />
                                    ) : (
                                      <VolumeX className="size-4 text-ink-muted" />
                                    )}
                                    <input
                                      type="range"
                                      min={0}
                                      max={100}
                                      step={5}
                                      value={soundEnabled ? soundVolume : 0}
                                      aria-label={t(lang, "soundVolumeLabel")}
                                      onChange={(e) =>
                                        setSoundVolume(Number(e.target.value))
                                      }
                                      onPointerUp={() => playSound("select")}
                                      onKeyUp={() => playSound("select")}
                                      className="h-1.5 flex-1 sm:w-32 sm:flex-none cursor-pointer accent-accent"
                                    />
                                    <span className="w-9 text-right font-mono text-xs tabular-nums text-ink-soft">
                                      {soundEnabled ? `${soundVolume}%` : "0%"}
                                    </span>
                                  </div>
                                }
                              />
                            </div>
                          )}

                          {activeTab === "uninstaller" && (
                            <div className="space-y-1">
                              <SettingRow
                                title={t(lang, "globalSilentLabel")}
                                description={t(lang, "globalSilentDesc")}
                                control={
                                  <SettingSwitch
                                    checked={globalSilentUninstall}
                                    onChange={setGlobalSilentUninstall}
                                    label={t(lang, "globalSilentLabel")}
                                  />
                                }
                              />

                              <SettingRow
                                title={t(lang, "confirmUninstallLabel")}
                                description={t(lang, "confirmUninstallDesc")}
                                control={
                                  <SettingSwitch
                                    checked={confirmBeforeUninstall}
                                    onChange={setConfirmBeforeUninstall}
                                    label={t(lang, "confirmUninstallLabel")}
                                  />
                                }
                              />

                              <SettingRow
                                title={t(lang, "autoSweepLabel")}
                                description={t(lang, "autoSweepDesc")}
                                control={
                                  <SettingSwitch
                                    checked={autoSweepAfterUninstall}
                                    onChange={setAutoSweepAfterUninstall}
                                    label={t(lang, "autoSweepLabel")}
                                  />
                                }
                              />
                            </div>
                          )}

                          {activeTab === "updates" && (
                            <div className="space-y-4">
                              <div className="rounded-lg border border-line bg-sunken/70 p-4">
                                <div className="flex flex-wrap items-center justify-between gap-3">
                                  <div className="min-w-0">
                                    <div className="flex items-center gap-2">
                                      <span className="font-mono text-sm font-semibold text-ink">
                                        {APP_VERSION}
                                      </span>
                                      {updateInfo?.updateAvailable && (
                                        <span className="inline-flex h-5 items-center rounded-full bg-success-soft px-2 font-mono text-[11px] font-medium text-success">
                                          v{updateInfo.latestVersion}
                                        </span>
                                      )}
                                    </div>
                                    <div className="mt-1 flex items-center gap-1.5 text-xs text-ink-muted">
                                      {updateInfo?.updateAvailable ? (
                                        <span className="text-success">
                                          {t(lang, "updateStatusAvailable")}
                                        </span>
                                      ) : updateInfo?.noReleasesYet ? (
                                        <span>
                                          {t(lang, "updateStatusNoReleases")}
                                        </span>
                                      ) : updateInfo ? (
                                        <>
                                          <CheckCircle2 className="size-3.5 text-success" />
                                          <span>
                                            {t(lang, "updateStatusUpToDate")}
                                          </span>
                                        </>
                                      ) : (
                                        <span>
                                          {t(lang, "updateStatusNotChecked")}
                                        </span>
                                      )}
                                    </div>
                                  </div>

                                  <div className="flex items-center gap-2">
                                    {updateInfo?.updateAvailable && (
                                      <Button
                                        variant="primary"
                                        size="sm"
                                        onClick={() => {
                                          setOpen(false);
                                          onOpenUpdateModal();
                                        }}
                                      >
                                        <Download className="size-3.5" />
                                        <span>
                                          {t(lang, "updateTopbarBtn")} v
                                          {updateInfo.latestVersion}
                                        </span>
                                      </Button>
                                    )}
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      disabled={checkingUpdate}
                                      onClick={onCheckUpdates}
                                    >
                                      {checkingUpdate ? (
                                        <Loader2 className="size-3.5 animate-spin" />
                                      ) : (
                                        <RefreshCw className="size-3.5" />
                                      )}
                                      <span>
                                        {checkingUpdate
                                          ? t(lang, "updateCheckingBtn")
                                          : t(lang, "updateCheckBtn")}
                                      </span>
                                    </Button>
                                  </div>
                                </div>
                              </div>

                              <div className="space-y-1">
                                <SettingRow
                                  title={t(lang, "updateAutoCheckLabel")}
                                  description={t(lang, "updateAutoCheckDesc")}
                                  control={
                                    <SettingSwitch
                                      checked={autoCheckUpdates}
                                      onChange={setAutoCheckUpdates}
                                      label={t(lang, "updateAutoCheckLabel")}
                                    />
                                  }
                                />

                                <SettingRow
                                  title={t(lang, "updateRepoLabel")}
                                  description={t(lang, "updateRepoDesc")}
                                  control={
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      onClick={() =>
                                        onOpenGithubUrl(
                                          "https://github.com/AbyssCL1/GhostSweep/releases",
                                        )
                                      }
                                    >
                                      <ExternalLink className="size-3.5" />
                                      <span>
                                        {t(lang, "updateOpenReleasesBtn")}
                                      </span>
                                    </Button>
                                  }
                                />
                              </div>
                            </div>
                          )}

                          {activeTab === "safety" && (
                            <div>
                              <SettingRow
                                title={t(lang, "regBackupsLabel")}
                                description={t(lang, "regBackupsDesc")}
                                control={
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    onClick={onOpenBackupsRoot}
                                  >
                                    <FolderOpen className="size-3.5" />
                                    <span>{t(lang, "openFolder")}</span>
                                  </Button>
                                }
                              />

                              {/* Distinct section divider between Registry Backups and Ignored Items */}
                              <div className="my-4 h-px bg-line" />

                              <div className="py-1">
                                <div className="text-sm font-medium text-ink">
                                  {t(lang, "ignoredItemsLabel")}
                                  {exclusions.length > 0 && (
                                    <span className="ml-2 font-mono text-xs text-ink-muted tabular-nums">
                                      ({exclusions.length})
                                    </span>
                                  )}
                                </div>
                                <p className="mt-0.5 text-xs text-ink-muted">
                                  {t(lang, "ignoredItemsDesc")}
                                </p>

                                {exclusions.length === 0 ? (
                                  <p className="mt-3 rounded-lg border border-dashed border-line bg-sunken/50 px-3.5 py-4 text-center text-xs text-ink-muted">
                                    {t(lang, "ignoredItemsEmpty")}
                                  </p>
                                ) : (
                                  <div className="mt-3 max-h-60 overflow-y-auto rounded-lg border border-line bg-sunken divide-y divide-line-subtle">
                                    {exclusions.map((ex) => (
                                      <div
                                        key={ex.id}
                                        className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                                      >
                                        <div className="min-w-0">
                                          <div className="truncate text-xs font-medium text-ink">
                                            {ex.name}
                                          </div>
                                          <div className="truncate font-mono text-[11px] text-ink-muted">
                                            {ex.path}
                                          </div>
                                        </div>
                                        <Button
                                          variant="ghost"
                                          size="sm"
                                          onClick={() =>
                                            onRemoveExclusion(ex.id)
                                          }
                                          className="shrink-0"
                                        >
                                          <RotateCcw className="size-3.5" />
                                          <span>{t(lang, "restore")}</span>
                                        </Button>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </div>
                          )}
                        </motion.div>
                      </motion.div>
                    </AnimatePresence>

                    {/* Mobile version footer (no divider line above) */}
                    <div className="mt-6 pt-2 sm:hidden">
                      <div className="font-mono text-[11px] text-ink-muted">
                        {APP_VERSION}
                      </div>
                    </div>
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
