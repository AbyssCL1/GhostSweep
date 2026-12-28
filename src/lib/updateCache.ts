import type { UpdateCheckResult } from "../types/forensics";

const UPDATE_CACHE_KEY = "ghostsweep.update_cache.v1";

function parseSemverTuple(raw: string): [number, number, number] | null {
  const cleaned = raw.trim().replace(/^[vV]/, "").split(/[-+]/)[0] ?? "";
  const parts = cleaned.split(".");
  if (parts.length === 0) return null;
  const major = Number.parseInt(parts[0] ?? "", 10);
  const minor = Number.parseInt(parts[1] ?? "0", 10);
  const patch = Number.parseInt(parts[2] ?? "0", 10);
  if (Number.isNaN(major) || Number.isNaN(minor) || Number.isNaN(patch)) {
    return null;
  }
  return [major, minor, patch];
}

function isStrictlyNewer(current: string, latest: string): boolean {
  const cur = parseSemverTuple(current);
  const lat = parseSemverTuple(latest);
  if (!cur || !lat) return false;
  if (lat[0] !== cur[0]) return lat[0] > cur[0];
  if (lat[1] !== cur[1]) return lat[1] > cur[1];
  return lat[2] > cur[2];
}

/**
 * Synchronously hydrates the last known available update so the topbar update
 * pill can render on frame 0 before WebView2 finishes any network round-trip.
 * Automatically discards stale entries once the running binary has updated.
 */
export function readCachedStartupUpdate(
  currentSemver: string,
): UpdateCheckResult | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(UPDATE_CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<UpdateCheckResult> | null;
    if (
      !parsed ||
      parsed.updateAvailable !== true ||
      typeof parsed.latestVersion !== "string" ||
      typeof parsed.currentVersion !== "string" ||
      typeof parsed.htmlUrl !== "string"
    ) {
      window.localStorage.removeItem(UPDATE_CACHE_KEY);
      return null;
    }

    if (
      parsed.currentVersion !== currentSemver ||
      !isStrictlyNewer(currentSemver, parsed.latestVersion)
    ) {
      window.localStorage.removeItem(UPDATE_CACHE_KEY);
      return null;
    }

    return {
      currentVersion: parsed.currentVersion,
      latestVersion: parsed.latestVersion,
      updateAvailable: true,
      noReleasesYet: false,
      releaseName:
        typeof parsed.releaseName === "string"
          ? parsed.releaseName
          : `v${parsed.latestVersion}`,
      releaseNotes:
        typeof parsed.releaseNotes === "string" ? parsed.releaseNotes : "",
      publishedAt:
        typeof parsed.publishedAt === "string" ? parsed.publishedAt : null,
      htmlUrl: parsed.htmlUrl,
      downloadUrl:
        typeof parsed.downloadUrl === "string" ? parsed.downloadUrl : null,
      sha256Url:
        typeof parsed.sha256Url === "string" ? parsed.sha256Url : null,
      assetName:
        typeof parsed.assetName === "string" ? parsed.assetName : null,
      assetSizeBytes:
        typeof parsed.assetSizeBytes === "number"
          ? parsed.assetSizeBytes
          : null,
    };
  } catch {
    return null;
  }
}

export function writeCachedStartupUpdate(
  result: UpdateCheckResult | null,
): void {
  if (typeof window === "undefined") return;
  try {
    if (result?.updateAvailable) {
      window.localStorage.setItem(UPDATE_CACHE_KEY, JSON.stringify(result));
    } else {
      window.localStorage.removeItem(UPDATE_CACHE_KEY);
    }
  } catch {
    // Ignore storage quota / private-mode errors
  }
}

export function clearCachedStartupUpdate(): void {
  writeCachedStartupUpdate(null);
}
