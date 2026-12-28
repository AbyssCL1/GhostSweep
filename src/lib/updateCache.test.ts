import { beforeEach, describe, expect, it } from "vitest";
import {
  clearCachedStartupUpdate,
  readCachedStartupUpdate,
  writeCachedStartupUpdate,
} from "./updateCache";
import type { UpdateCheckResult } from "../types/forensics";

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
  };
}

const SAMPLE_UPDATE: UpdateCheckResult = {
  currentVersion: "0.1.0",
  latestVersion: "0.1.1",
  updateAvailable: true,
  noReleasesYet: false,
  releaseName: "GhostSweep v0.1.1",
  releaseNotes: "Zen Sweep Ghost icon",
  publishedAt: "2026-12-28T03:58:00Z",
  htmlUrl: "https://github.com/AbyssCL1/GhostSweep/releases/tag/v0.1.1",
  downloadUrl:
    "https://github.com/AbyssCL1/GhostSweep/releases/download/v0.1.1/GhostSweep.exe",
  sha256Url:
    "https://github.com/AbyssCL1/GhostSweep/releases/download/v0.1.1/SHA256SUMS.txt",
  assetName: "GhostSweep.exe",
  assetSizeBytes: 14_350_848,
};

describe("updateCache", () => {
  beforeEach(() => {
    const storage = createMemoryStorage();
    Object.defineProperty(globalThis, "window", {
      value: { localStorage: storage },
      configurable: true,
      writable: true,
    });
  });

  it("hydrates a cached update when running version matches and latest is newer", () => {
    writeCachedStartupUpdate(SAMPLE_UPDATE);
    const cached = readCachedStartupUpdate("0.1.0");
    expect(cached?.updateAvailable).toBe(true);
    expect(cached?.latestVersion).toBe("0.1.1");
  });

  it("discards stale cache once the running binary has updated to latest", () => {
    writeCachedStartupUpdate(SAMPLE_UPDATE);
    expect(readCachedStartupUpdate("0.1.1")).toBeNull();
    expect(readCachedStartupUpdate("0.1.0")).toBeNull();
  });

  it("clears cache when updateAvailable is false or cleared explicitly", () => {
    writeCachedStartupUpdate(SAMPLE_UPDATE);
    writeCachedStartupUpdate({ ...SAMPLE_UPDATE, updateAvailable: false });
    expect(readCachedStartupUpdate("0.1.0")).toBeNull();

    writeCachedStartupUpdate(SAMPLE_UPDATE);
    clearCachedStartupUpdate();
    expect(readCachedStartupUpdate("0.1.0")).toBeNull();
  });
});
