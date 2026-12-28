import { create } from "zustand";
import { playSound, setSoundSettings } from "../lib/sound";
import type { ResolvedLanguage } from "../lib/i18n";
import type { FindingCategory } from "../types/forensics";

export type AppSection =
  | "scanner"
  | "uninstaller"
  | "storage"
  | "startup"
  | "crashes"
  | "upscaler"
  | "disks"
  | "hardware"
  | "audit"
  | "history";
export type CategoryFilter = "all" | FindingCategory;
export type SortMode = "size" | "name";
export type ToastTone = "info" | "success" | "warning" | "error";
export type ThemePreference = "system" | "dark" | "light";
export type ResolvedTheme = "dark" | "light";
export type SettingsTab =
  | "appearance"
  | "audio"
  | "uninstaller"
  | "updates"
  | "safety";

export interface ThemeTransitionOrigin {
  x: number;
  y: number;
}

export interface ToastItem {
  id: string;
  message: string;
  tone: ToastTone;
  durationMs: number;
}

interface PersistedSettings {
  soundEnabled: boolean;
  soundVolume: number; // 0..100
  globalSilentUninstall: boolean;
  confirmBeforeUninstall: boolean;
  autoSweepAfterUninstall: boolean;
  autoCheckUpdates: boolean;
  theme: ThemePreference;
  /** Explicit language override chosen by user, or null to default to Windows language */
  language: ResolvedLanguage | null;
}

const STORAGE_KEY = "ghostsweep.settings.v1";

const DEFAULT_SETTINGS: PersistedSettings = {
  soundEnabled: true,
  soundVolume: 55,
  globalSilentUninstall: false,
  confirmBeforeUninstall: true,
  autoSweepAfterUninstall: true,
  autoCheckUpdates: true,
  theme: "system",
  language: null,
};

export function detectBrowserSystemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || !window.matchMedia) return "dark";
  return window.matchMedia("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

export function detectBrowserSystemLanguage(): ResolvedLanguage {
  if (typeof navigator === "undefined") return "en";
  const candidates =
    Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language];
  for (const raw of candidates) {
    if (!raw) continue;
    const norm = raw.trim().toLowerCase();
    if (norm === "es" || norm.startsWith("es-") || norm.startsWith("es_")) {
      return "es";
    }
    if (norm === "en" || norm.startsWith("en-") || norm.startsWith("en_")) {
      return "en";
    }
  }
  return "en";
}

function resolveTheme(
  pref: ThemePreference,
  sys: ResolvedTheme,
): ResolvedTheme {
  return pref === "system" ? sys : pref;
}

function loadPersistedSettings(): PersistedSettings {
  if (typeof window === "undefined") return { ...DEFAULT_SETTINGS };
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_SETTINGS };
    const parsed = JSON.parse(raw) as Partial<
      Omit<PersistedSettings, "language"> & { language: string | null }
    >;
    const theme: ThemePreference =
      parsed.theme === "light" ||
      parsed.theme === "dark" ||
      parsed.theme === "system"
        ? parsed.theme
        : DEFAULT_SETTINGS.theme;
    const language: ResolvedLanguage | null =
      parsed.language === "es" || parsed.language === "en"
        ? parsed.language
        : null;
    return {
      soundEnabled:
        typeof parsed.soundEnabled === "boolean"
          ? parsed.soundEnabled
          : DEFAULT_SETTINGS.soundEnabled,
      soundVolume:
        typeof parsed.soundVolume === "number" &&
        Number.isFinite(parsed.soundVolume)
          ? Math.round(Math.min(100, Math.max(0, parsed.soundVolume)))
          : DEFAULT_SETTINGS.soundVolume,
      globalSilentUninstall:
        typeof parsed.globalSilentUninstall === "boolean"
          ? parsed.globalSilentUninstall
          : DEFAULT_SETTINGS.globalSilentUninstall,
      confirmBeforeUninstall:
        typeof parsed.confirmBeforeUninstall === "boolean"
          ? parsed.confirmBeforeUninstall
          : DEFAULT_SETTINGS.confirmBeforeUninstall,
      autoSweepAfterUninstall:
        typeof parsed.autoSweepAfterUninstall === "boolean"
          ? parsed.autoSweepAfterUninstall
          : DEFAULT_SETTINGS.autoSweepAfterUninstall,
      autoCheckUpdates:
        typeof parsed.autoCheckUpdates === "boolean"
          ? parsed.autoCheckUpdates
          : DEFAULT_SETTINGS.autoCheckUpdates,
      theme,
      language,
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

function savePersistedSettings(next: PersistedSettings): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage quota / private mode errors
  }
}

function writeThemeDom(resolved: ResolvedTheme): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.theme = resolved;
  root.classList.toggle("dark", resolved === "dark");
  root.style.backgroundColor = resolved === "light" ? "#f3f4f6" : "#0a0a0a";
}

function writeLanguageDom(resolved: ResolvedLanguage): void {
  if (typeof document === "undefined") return;
  document.documentElement.lang = resolved;
}

let fallbackTransitionTimer: number | undefined;

export function applyThemeToDocument(
  resolved: ResolvedTheme,
  options?: { animate?: boolean; origin?: ThemeTransitionOrigin },
): void {
  if (typeof document === "undefined" || typeof window === "undefined") return;
  const root = document.documentElement;
  const current = root.dataset.theme;
  const prefersReduced =
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

  if (!options?.animate || prefersReduced || current === resolved) {
    writeThemeDom(resolved);
    return;
  }

  if (typeof document.startViewTransition === "function") {
    const x = options.origin?.x ?? window.innerWidth / 2;
    const y = options.origin?.y ?? window.innerHeight / 2;
    const maxRadius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y),
    );
    root.style.setProperty("--theme-x", `${Math.round(x)}px`);
    root.style.setProperty("--theme-y", `${Math.round(y)}px`);
    root.style.setProperty("--theme-r", `${Math.ceil(maxRadius)}px`);
    try {
      document.startViewTransition(() => {
        writeThemeDom(resolved);
      });
      return;
    } catch {
      // Fall through to CSS transition fallback
    }
  }

  if (fallbackTransitionTimer !== undefined) {
    window.clearTimeout(fallbackTransitionTimer);
  }
  root.classList.add("theme-transitioning");
  writeThemeDom(resolved);
  fallbackTransitionTimer = window.setTimeout(() => {
    root.classList.remove("theme-transitioning");
    fallbackTransitionTimer = undefined;
  }, 280);
}

const initialSettings = loadPersistedSettings();
const initialSystemTheme = detectBrowserSystemTheme();
const initialSystemLanguage = detectBrowserSystemLanguage();
const initialResolvedTheme = resolveTheme(
  initialSettings.theme,
  initialSystemTheme,
);
const initialResolvedLanguage: ResolvedLanguage =
  initialSettings.language ?? initialSystemLanguage;

setSoundSettings({
  enabled: initialSettings.soundEnabled,
  volume: initialSettings.soundVolume / 100,
});
applyThemeToDocument(initialResolvedTheme, { animate: false });
writeLanguageDom(initialResolvedLanguage);

interface UiState {
  activeSection: AppSection;
  categoryFilter: CategoryFilter;
  searchQuery: string;
  sortMode: SortMode;
  activeFindingId: string | null;
  selectedIds: Set<string>;
  commandPaletteOpen: boolean;
  settingsOpen: boolean;
  settingsTab: SettingsTab;

  // Persistent user settings
  soundEnabled: boolean;
  soundVolume: number;
  globalSilentUninstall: boolean;
  confirmBeforeUninstall: boolean;
  autoSweepAfterUninstall: boolean;
  autoCheckUpdates: boolean;
  theme: ThemePreference;
  systemTheme: ResolvedTheme;
  resolvedTheme: ResolvedTheme;
  /** User's explicit language override, or null when following Windows default */
  languageOverride: ResolvedLanguage | null;
  systemLanguage: ResolvedLanguage;
  resolvedLanguage: ResolvedLanguage;
  /** Tracks whether initial OS prefs from Rust have already been synchronized */
  osPrefsSynced: boolean;

  toasts: ToastItem[];

  setActiveSection: (section: AppSection) => void;
  setCategoryFilter: (next: CategoryFilter) => void;
  setSearchQuery: (q: string) => void;
  setSortMode: (mode: SortMode) => void;
  setActiveFindingId: (id: string | null) => void;
  toggleSelected: (id: string) => void;
  setItemSelected: (id: string, selected: boolean) => void;
  setSelectedIds: (ids: Set<string>) => void;
  clearSelection: () => void;
  setCommandPaletteOpen: (open: boolean) => void;
  setSettingsOpen: (open: boolean, tab?: SettingsTab) => void;
  setSettingsTab: (tab: SettingsTab) => void;

  toggleSound: () => void;
  setSoundVolume: (volume: number) => void;
  setGlobalSilentUninstall: (enabled: boolean) => void;
  setConfirmBeforeUninstall: (enabled: boolean) => void;
  setAutoSweepAfterUninstall: (enabled: boolean) => void;
  setAutoCheckUpdates: (enabled: boolean) => void;
  setTheme: (theme: ThemePreference, origin?: ThemeTransitionOrigin) => void;
  setLanguage: (lang: ResolvedLanguage) => void;
  syncSystemPreferences: (
    prefs: { theme?: ResolvedTheme; language?: ResolvedLanguage },
    animate?: boolean,
  ) => void;

  pushToast: (message: string, tone?: ToastTone) => void;
  dismissToast: (id: string) => void;
}

function persistFromState(s: UiState): void {
  savePersistedSettings({
    soundEnabled: s.soundEnabled,
    soundVolume: s.soundVolume,
    globalSilentUninstall: s.globalSilentUninstall,
    confirmBeforeUninstall: s.confirmBeforeUninstall,
    autoSweepAfterUninstall: s.autoSweepAfterUninstall,
    autoCheckUpdates: s.autoCheckUpdates,
    theme: s.theme,
    language: s.languageOverride,
  });
}

let toastSeq = 0;

export const useUiStore = create<UiState>((set) => ({
  activeSection: "scanner",
  categoryFilter: "all",
  searchQuery: "",
  sortMode: "size",
  activeFindingId: null,
  selectedIds: new Set<string>(),
  commandPaletteOpen: false,
  settingsOpen: false,
  settingsTab: "appearance",

  soundEnabled: initialSettings.soundEnabled,
  soundVolume: initialSettings.soundVolume,
  globalSilentUninstall: initialSettings.globalSilentUninstall,
  confirmBeforeUninstall: initialSettings.confirmBeforeUninstall,
  autoSweepAfterUninstall: initialSettings.autoSweepAfterUninstall,
  autoCheckUpdates: initialSettings.autoCheckUpdates,
  theme: initialSettings.theme,
  systemTheme: initialSystemTheme,
  resolvedTheme: initialResolvedTheme,
  languageOverride: initialSettings.language,
  systemLanguage: initialSystemLanguage,
  resolvedLanguage: initialResolvedLanguage,
  osPrefsSynced: false,

  toasts: [],

  setActiveSection: (section) => {
    playSound("select");
    set({ activeSection: section });
  },

  setCategoryFilter: (next) => {
    playSound("select");
    set({ activeSection: "scanner", categoryFilter: next });
  },

  setSearchQuery: (q) => set({ searchQuery: q }),

  setSortMode: (mode) => {
    playSound("tick");
    set({ sortMode: mode });
  },

  setActiveFindingId: (id) => set({ activeFindingId: id }),

  toggleSelected: (id) =>
    set((state) => {
      const next = new Set(state.selectedIds);
      if (next.has(id)) {
        next.delete(id);
        playSound("toggleOff");
      } else {
        next.add(id);
        playSound("toggleOn");
      }
      return { selectedIds: next };
    }),

  setItemSelected: (id, selected) =>
    set((state) => {
      const has = state.selectedIds.has(id);
      if (has === selected) return state;
      const next = new Set(state.selectedIds);
      if (selected) {
        next.add(id);
        playSound("tick");
      } else {
        next.delete(id);
        playSound("tick");
      }
      return { selectedIds: next };
    }),

  setSelectedIds: (ids) => {
    playSound("select");
    set({ selectedIds: ids });
  },

  clearSelection: () => {
    playSound("tap");
    set({ selectedIds: new Set<string>() });
  },

  setCommandPaletteOpen: (open) => {
    playSound(open ? "open" : "close");
    set({ commandPaletteOpen: open });
  },

  setSettingsOpen: (open, tab) => {
    playSound(open ? "open" : "close");
    set((state) => ({
      settingsOpen: open,
      settingsTab: tab ?? state.settingsTab,
    }));
  },

  setSettingsTab: (tab) => {
    playSound("select");
    set({ settingsTab: tab });
  },

  toggleSound: () =>
    set((state) => {
      const nextEnabled = !state.soundEnabled;
      setSoundSettings({ enabled: nextEnabled });
      if (nextEnabled) playSound("toggleOn");
      const nextState = { ...state, soundEnabled: nextEnabled };
      persistFromState(nextState);
      return { soundEnabled: nextEnabled };
    }),

  setSoundVolume: (volume) =>
    set((state) => {
      const clamped = Math.round(Math.min(100, Math.max(0, volume)));
      const nextEnabled = clamped > 0 ? true : state.soundEnabled;
      setSoundSettings({ enabled: nextEnabled, volume: clamped / 100 });
      const nextState = {
        ...state,
        soundEnabled: nextEnabled,
        soundVolume: clamped,
      };
      persistFromState(nextState);
      return { soundEnabled: nextEnabled, soundVolume: clamped };
    }),

  setGlobalSilentUninstall: (enabled) =>
    set((state) => {
      playSound(enabled ? "toggleOn" : "toggleOff");
      const nextState = { ...state, globalSilentUninstall: enabled };
      persistFromState(nextState);
      return { globalSilentUninstall: enabled };
    }),

  setConfirmBeforeUninstall: (enabled) =>
    set((state) => {
      playSound(enabled ? "toggleOn" : "toggleOff");
      const nextState = { ...state, confirmBeforeUninstall: enabled };
      persistFromState(nextState);
      return { confirmBeforeUninstall: enabled };
    }),

  setAutoSweepAfterUninstall: (enabled) =>
    set((state) => {
      playSound(enabled ? "toggleOn" : "toggleOff");
      const nextState = { ...state, autoSweepAfterUninstall: enabled };
      persistFromState(nextState);
      return { autoSweepAfterUninstall: enabled };
    }),

  setAutoCheckUpdates: (enabled) =>
    set((state) => {
      playSound(enabled ? "toggleOn" : "toggleOff");
      const nextState = { ...state, autoCheckUpdates: enabled };
      persistFromState(nextState);
      return { autoCheckUpdates: enabled };
    }),

  setTheme: (theme, origin) =>
    set((state) => {
      playSound("select");
      const nextResolved = resolveTheme(theme, state.systemTheme);
      applyThemeToDocument(nextResolved, { animate: true, origin });
      const nextState = { ...state, theme, resolvedTheme: nextResolved };
      persistFromState(nextState);
      return { theme, resolvedTheme: nextResolved };
    }),

  setLanguage: (language) =>
    set((state) => {
      playSound("select");
      writeLanguageDom(language);
      // If user picks the same language as Windows, clear override so it stays synced naturally
      const nextOverride = language === state.systemLanguage ? null : language;
      const nextState = {
        ...state,
        languageOverride: nextOverride,
        resolvedLanguage: language,
      };
      persistFromState(nextState);
      return {
        languageOverride: nextOverride,
        resolvedLanguage: language,
      };
    }),

  syncSystemPreferences: (prefs, animate = false) =>
    set((state) => {
      const nextSystemTheme = prefs.theme ?? state.systemTheme;
      const nextSystemLanguage = prefs.language ?? state.systemLanguage;
      const nextResolvedTheme = resolveTheme(state.theme, nextSystemTheme);

      // If Windows language changed live while the app is open, automatically follow it!
      // On initial sync, apply Windows language whenever user hasn't set an explicit override.
      const osLanguageChangedLive =
        state.osPrefsSynced && nextSystemLanguage !== state.systemLanguage;
      const nextLanguageOverride = osLanguageChangedLive
        ? null
        : state.languageOverride;
      const nextResolvedLanguage: ResolvedLanguage =
        nextLanguageOverride ?? nextSystemLanguage;

      if (nextResolvedTheme !== state.resolvedTheme) {
        applyThemeToDocument(nextResolvedTheme, { animate });
      }
      if (nextResolvedLanguage !== state.resolvedLanguage) {
        writeLanguageDom(nextResolvedLanguage);
      }

      if (osLanguageChangedLive && state.languageOverride !== null) {
        savePersistedSettings({
          soundEnabled: state.soundEnabled,
          soundVolume: state.soundVolume,
          globalSilentUninstall: state.globalSilentUninstall,
          confirmBeforeUninstall: state.confirmBeforeUninstall,
          autoSweepAfterUninstall: state.autoSweepAfterUninstall,
          autoCheckUpdates: state.autoCheckUpdates,
          theme: state.theme,
          language: null,
        });
      }

      if (
        state.osPrefsSynced &&
        nextSystemTheme === state.systemTheme &&
        nextSystemLanguage === state.systemLanguage &&
        nextResolvedTheme === state.resolvedTheme &&
        nextResolvedLanguage === state.resolvedLanguage &&
        nextLanguageOverride === state.languageOverride
      ) {
        return state;
      }

      return {
        osPrefsSynced: true,
        systemTheme: nextSystemTheme,
        resolvedTheme: nextResolvedTheme,
        systemLanguage: nextSystemLanguage,
        languageOverride: nextLanguageOverride,
        resolvedLanguage: nextResolvedLanguage,
      };
    }),

  pushToast: (message, tone = "info") => {
    const id = `toast-${++toastSeq}`;
    const durationMs = tone === "error" ? 6000 : 3500;
    if (tone === "error") playSound("error");
    else if (tone === "success") playSound("success");
    else playSound("notice");

    set((state) => ({
      toasts: [...state.toasts.slice(-3), { id, message, tone, durationMs }],
    }));

    window.setTimeout(() => {
      set((state) => ({
        toasts: state.toasts.filter((t) => t.id !== id),
      }));
    }, durationMs);
  },

  dismissToast: (id) =>
    set((state) => ({
      toasts: state.toasts.filter((t) => t.id !== id),
    })),
}));
