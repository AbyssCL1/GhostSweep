import { describe, expect, it } from "vitest";
import {
  localizeBackendAuditDetail,
  localizeBackendAuditStep,
  localizeBackendAuditValue,
  localizeBackendBloatNote,
  localizeBackendEvidence,
  localizeBackendFindingName,
  localizeBackendSubtitle,
} from "./localizeBackend";

describe("backend Spanish localizer", () => {
  it("translates Scanner evidence, names, and subtitles cleanly", () => {
    expect(
      localizeBackendEvidence(
        "es",
        "Knowledge Base: belongs to 'Brave Browser' (Brave Software) — not installed on this PC",
      ),
    ).toBe(
      "Base de firmas: pertenece a 'Brave Browser' (Brave Software) — no está instalado en este PC",
    );
    expect(localizeBackendEvidence("es", "Last modified 4 day(s) ago")).toBe(
      "Última modificación hace 4 día(s)",
    );
    expect(
      localizeBackendEvidence("es", "Detected content: Settings · Saves"),
    ).toBe("Contenido detectado: Ajustes · Partidas");
    expect(
      localizeBackendSubtitle("es", "Deleted executable: C:\\Games\\bfv.exe"),
    ).toBe("Ejecutable eliminado: C:\\Games\\bfv.exe");
    expect(
      localizeBackendFindingName("es", "Rotated log (LOG.old) — Claude"),
    ).toBe("Log rotado (LOG.old) — Claude");
  });

  it("translates System Audit values, telemetry details, and steps cleanly", () => {
    expect(localizeBackendAuditValue("es", "Driver Default (~4 GB)")).toBe(
      "Por defecto del driver (~4 GB)",
    );
    expect(localizeBackendAuditValue("es", "10 GB (or Unlimited)")).toBe(
      "10 GB (o Ilimitado)",
    );
    expect(localizeBackendAuditValue("es", "Enabled (8 GB BAR)")).toBe(
      "Activado (BAR de 8 GB)",
    );
    expect(
      localizeBackendAuditDetail(
        "es",
        "Current setting: Driver Default (~4 GB)",
      ),
    ).toBe("Ajuste actual: Por defecto del driver (~4 GB)");
    expect(
      localizeBackendAuditDetail("es", "Maximum processor state (AC): 100%"),
    ).toBe("Estado máximo del procesador (CA): 100%");
    expect(
      localizeBackendAuditStep(
        "es",
        "nvidia_shader_cache",
        0,
        "Reversible 1-click fix via official nvapi64.dll (sets Global Shader Cache Size to 10 GB).",
      ),
    ).toContain("API oficial de NVIDIA");
  });

  it("translates Uninstaller bloat notes and preserves English unchanged", () => {
    const note = "Preinstalled Bing News feed app. Safe to remove.";
    expect(localizeBackendBloatNote("en", note)).toBe(note);
    expect(localizeBackendBloatNote("es", note)).toBe(
      "App preinstalada de noticias de Bing. Segura de eliminar.",
    );
  });
});
