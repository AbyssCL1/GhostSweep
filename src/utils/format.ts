import type { ResolvedLanguage } from "../lib/i18n";
import type { FindingCategory } from "../types/forensics";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"] as const;
  const idx = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1,
  );
  const value = bytes / Math.pow(1024, idx);
  const unit = units[idx] ?? "B";
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(idx >= 2 ? 2 : 1)} ${unit}`;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatShortDate(
  iso: string | null,
  lang: ResolvedLanguage = "en",
): string {
  if (!iso) return "—";
  // Parse date-only `YYYY-MM-DD` strings in local time instead of UTC midnight,
  // avoiding an off-by-one day shift in negative UTC offsets (e.g. UTC-3).
  const dateOnly = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso.trim());
  const d = dateOnly
    ? new Date(
        Number(dateOnly[1]),
        Number(dateOnly[2]) - 1,
        Number(dateOnly[3]),
      )
    : new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(lang === "es" ? "es-ES" : "en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
  });
}

export function getCategoryLabel(
  category: FindingCategory,
  lang: ResolvedLanguage = "en",
): string {
  if (lang === "es") {
    switch (category) {
      case "folder":
        return "Carpetas basura";
      case "saves":
        return "Partidas y Configs";
      case "registry":
        return "Registro";
      case "firewall":
        return "Firewall";
      case "temp":
        return "Temporales y .old";
    }
  }
  switch (category) {
    case "folder":
      return "Junk Folders";
    case "saves":
      return "Saves & Configs";
    case "registry":
      return "Registry";
    case "firewall":
      return "Firewall";
    case "temp":
      return "Temp & .old";
  }
}

/** Safely extracts a user-facing message from Rust's typed `AppError` `{ code, message }`. */
export function extractAppErrorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err && typeof err === "object") {
    const record = err as Record<string, unknown>;
    if (typeof record["message"] === "string" && record["message"].length > 0) {
      return record["message"];
    }
    if (typeof record["code"] === "string") {
      return `Error (${record["code"]})`;
    }
  }
  return "Could not complete the requested operation.";
}
