import { describe, expect, it } from "vitest";
import {
  extractAppErrorMessage,
  formatBytes,
  formatDuration,
  formatShortDate,
  getCategoryLabel,
} from "./format";

describe("format utilities", () => {
  it("formats byte sizes cleanly", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(-10)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(1024 * 1024 * 15)).toBe("15.00 MB");
    expect(formatBytes(1024 * 1024 * 1024 * 3.5)).toBe("3.50 GB");
  });

  it("formats durations cleanly", () => {
    expect(formatDuration(450)).toBe("450 ms");
    expect(formatDuration(4250)).toBe("4.25 s");
  });

  it("formats YYYY-MM-DD dates without timezone day-shift", () => {
    expect(formatShortDate("2026-10-22")).toBe("Oct 22, 2026");
    expect(formatShortDate("2026-06-15")).toBe("Jun 15, 2026");
    expect(formatShortDate(null)).toBe("—");
  });

  it("maps all 5 forensic categories cleanly in English", () => {
    expect(getCategoryLabel("folder")).toBe("Junk Folders");
    expect(getCategoryLabel("saves")).toBe("Saves & Configs");
    expect(getCategoryLabel("temp")).toBe("Temp & .old");
    expect(getCategoryLabel("registry")).toBe("Registry");
    expect(getCategoryLabel("firewall")).toBe("Firewall");
  });

  it("extracts messages from typed Rust AppError objects", () => {
    expect(
      extractAppErrorMessage({
        code: "path_traversal",
        message: "Path traversal ('..') is not allowed",
      }),
    ).toBe("Path traversal ('..') is not allowed");
    expect(extractAppErrorMessage("Direct error")).toBe("Direct error");
    expect(extractAppErrorMessage(null)).toContain("Could not complete");
  });
});
