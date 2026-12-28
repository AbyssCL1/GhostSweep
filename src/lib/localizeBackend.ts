import { localizeContentTag } from "./i18n";
import type { ResolvedLanguage } from "./i18n";

const EXACT_AUDIT_VALUES_ES: Record<string, string> = {
  Enabled: "Activado",
  Disabled: "Desactivado",
  Optimal: "Óptimo",
  "Not detected": "No detectado",
  Unknown: "Desconocido",
  Unavailable: "No disponible",
  "Rated profile": "Perfil nominal",
  "Single-Channel (1 stick)": "Un solo canal (1 módulo)",
  "Dual-Channel (A2 + B2)": "Doble canal (A2 + B2)",
  "Dual-Channel": "Doble canal",
  "Enabled (if supported)": "Activado (si es compatible)",
  "Integrated GPU": "GPU integrada",
  "Full width": "Ancho completo",
  "Optional (ON for Frame Gen)": "Opcional (Activado para Frame Gen)",
  "Enabled (G-Sync / FreeSync)": "Activado (G-Sync / FreeSync)",
  "Recording active": "Grabación activa",
  "Driver Default (~4 GB)": "Por defecto del driver (~4 GB)",
  "Driver Default": "Por defecto del driver",
  Unlimited: "Ilimitado",
  "10 GB (or Unlimited)": "10 GB (o Ilimitado)",
  "Unlimited (or 10 GB+)": "Ilimitado (o 10 GB+)",
  "Normal (Driver Default)": "Normal (Por defecto del driver)",
  "Normal (Global default)": "Normal (Global por defecto)",
  "Normal (Per-game override if needed)":
    "Normal (Ajuste por juego si hace falta)",
  Adaptive: "Adaptable",
  "Prefer Maximum Performance": "Preferir rendimiento máximo",
  "Driver Controlled": "Controlado por el driver",
  "Prefer Consistent Performance": "Preferir rendimiento constante",
  "Up to date": "Actualizado",
  "< 5 months old": "< 5 meses de antigüedad",
  "Balanced / High Perf (100% CPU)": "Equilibrado / Alto rend. (100% CPU)",
  "Active (VBS/HVCI)": "Activo (VBS/HVCI)",
  "Off for max FPS (security tradeoff)":
    "Desactivado para más FPS (compromiso de seguridad)",
  "Forced HPET (useplatformclock=Yes)": "HPET forzado (useplatformclock=Yes)",
  "Default (TSC)": "Por defecto (TSC)",
  "Disabled (Clean cold boot)": "Desactivado (Inicio en frío limpio)",
  "System Managed (>= 2 GB)": "Administrado por el sistema (>= 2 GB)",
  "Disabled (1:1 Raw)": "Desactivado (1:1 real)",
  "Disabled (raw 1:1 input)": "Desactivado (entrada 1:1 real)",
  "Disabled (best latency)": "Desactivado (menor latencia)",
  "Disabled at boot": "Desactivado al inicio",
  "No heavy bloat at boot": "Sin apps pesadas al inicio",
  ">= 15% free": ">= 15% libre",
  Healthy: "Saludable",
  "Not analyzed": "Sin analizar",
  "Not analyzed yet": "Sin analizar aún",
  "Analyze on demand (~20s)": "Analizar bajo demanda (~20s)",
  "Clean via DISM": "Limpiar con DISM",
  "No cleanup needed": "No requiere limpieza",
  "Wi-Fi / No Ethernet": "Wi-Fi / Sin Ethernet",
  "1 Gbps or higher": "1 Gbps o superior",
  "Disabled / Not active": "Desactivado / Inactivo",
  "Not set": "Sin establecer",
  "System default": "Por defecto del sistema",
  "Default (Enabled)": "Por defecto (Activado)",
  "Not enabled": "No activado",
  "Enabled (not running)": "Activado (inactivo)",
  Running: "En ejecución",
  "Yes (Forced)": "Sí (Forzado)",
  "Not set (Default TSC)": "Sin establecer (TSC por defecto)",
  "Never / Unknown": "Nunca / Desconocido",
  Desktop: "Escritorio",
  "Laptop / Mobile": "Portátil / Laptop",
  Yes: "Sí",
  No: "No",
};

export function localizeBackendAuditValue(
  lang: ResolvedLanguage,
  raw: string,
): string {
  if (lang === "en") return raw;
  const trimmed = raw.trim();
  const exact = EXACT_AUDIT_VALUES_ES[trimmed];
  if (exact) return exact;

  // Dynamic patterns from audit.rs
  let m: RegExpExecArray | null;

  if ((m = /^Enabled \((.+?) GB BAR\)$/.exec(trimmed))) {
    return `Activado (BAR de ${m[1]} GB)`;
  }
  if ((m = /^Disabled \((.+?) MiB BAR\)$/.exec(trimmed))) {
    return `Desactivado (BAR de ${m[1]} MiB)`;
  }
  if ((m = /^Single-Channel \((.+)\)$/.exec(trimmed))) {
    return `Un solo canal (${m[1]})`;
  }
  if ((m = /^Multi-Channel \((\d+) sticks\)$/.exec(trimmed))) {
    return `Múltiple canal (${m[1]} módulos)`;
  }
  if ((m = /^Custom \(0x([0-9A-Fa-f]+)\)$/.exec(trimmed))) {
    return `Personalizado (0x${m[1]})`;
  }
  if ((m = /^Enabled \((\d+)d uptime\)$/.exec(trimmed))) {
    return `Activado (${m[1]}d encendido)`;
  }
  if ((m = /^(\d+) bloat app\(s\) enabled$/.exec(trimmed))) {
    return `${m[1]} app(s) pesada(s) al inicio`;
  }
  if ((m = /^Clean \((\d+) active\)$/.exec(trimmed))) {
    return `Limpio (${m[1]} activas)`;
  }
  if ((m = /^Clean \((.+?), 0 pkg\)$/.exec(trimmed))) {
    return `Limpio (${m[1]}, 0 paq.)`;
  }
  if ((m = /^(.+?) ([\d.]+)% free \(([\d.]+) GB\)$/.exec(trimmed))) {
    return `${m[1]} ${m[2]}% libre (${m[3]} GB)`;
  }
  if ((m = /^(.+?) \(CPU capped at (\d+)%\)$/.exec(trimmed))) {
    return `${m[1]} (CPU limitada al ${m[2]}%)`;
  }
  if ((m = /^(\d+) days? old$/.exec(trimmed))) {
    return `Hace ${m[1]} día(s)`;
  }
  if ((m = /^(\d+) months? old$/.exec(trimmed))) {
    return `Hace ${m[1]} mes(es)`;
  }
  if ((m = /^(\d+) pkg reclaimable \((.+)\)$/.exec(trimmed))) {
    return `${m[1]} paq. recuperables (${m[2]})`;
  }
  if ((m = /^Reclaimable \((.+)\)$/.exec(trimmed))) {
    return `Recuperable (${m[1]})`;
  }

  return raw;
}

const EXACT_AUDIT_DETAILS_ES: Record<string, string> = {
  "Win32_PhysicalMemory returned no speed telemetry.":
    "Win32_PhysicalMemory no devolvió telemetría de velocidad.",
  "No active pagefile.sys found.":
    "No se encontró ningún pagefile.sys activo.",
  "Run on demand so System Audit stays instant (~2s).":
    "Se ejecuta bajo demanda para que la Auditoría del Sistema sea instantánea (~2s).",
};

export function localizeBackendAuditDetail(
  lang: ResolvedLanguage,
  line: string,
): string {
  if (lang === "en") return line;
  const trimmed = line.trim();
  const exact = EXACT_AUDIT_DETAILS_ES[trimmed];
  if (exact) return exact;

  if (trimmed.startsWith("Applies via official")) {
    return "Se aplica mediante la API oficial de NVIDIA DRS (toma efecto al abrir el siguiente juego).";
  }
  if (trimmed.startsWith("Use Prefer Maximum Performance per-game")) {
    return "Usa 'Preferir rendimiento máximo' por juego solo en títulos antiguos que bajen las frecuencias de GPU.";
  }
  if (trimmed.startsWith("Uses Windows' official")) {
    return "Usa las banderas oficiales de inicio de Windows (idéntico al Administrador de tareas).";
  }
  if (trimmed.startsWith("Read-only check:")) {
    return trimmed.replace("Read-only check:", "Comprobación solo lectura:");
  }

  let m: RegExpExecArray | null;

  if ((m = /^NVAPI DRS Global Profile \(Setting (0x[0-9A-Fa-f]+)\)$/.exec(trimmed))) {
    return `Perfil global NVAPI DRS (Ajuste ${m[1]})`;
  }
  if ((m = /^Current setting: (.+)$/.exec(trimmed))) {
    return `Ajuste actual: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Total memory: (.+)$/.exec(trimmed))) {
    return `Memoria total: ${m[1]}`;
  }
  if ((m = /^Detected DIMMs: (.+)$/.exec(trimmed))) {
    return `Módulos DIMM detectados: ${m[1]}`;
  }
  if ((m = /^Populated slots: (.+)$/.exec(trimmed))) {
    return `Ranuras ocupadas: ${m[1]}`;
  }
  if ((m = /^Allocated BAR aperture: (\d+) MiB \((.+)\)$/.exec(trimmed))) {
    return `Apertura BAR asignada: ${m[1]} MiB (${m[2]})`;
  }
  if ((m = /^Current BAR1 aperture: (\d+) MiB \(legacy 256 MiB window\)$/.exec(trimmed))) {
    return `Apertura BAR1 actual: ${m[1]} MiB (ventana heredada de 256 MiB)`;
  }
  if ((m = /^Link width: x(\d+) \(card supports x(\d+)\)$/.exec(trimmed))) {
    return `Ancho de enlace: x${m[1]} (la tarjeta soporta x${m[2]})`;
  }
  if ((m = /^PCIe generation: Gen (\d+) \(card supports Gen (\d+)\)$/.exec(trimmed))) {
    return `Generación PCIe: Gen ${m[1]} (la tarjeta soporta Gen ${m[2]})`;
  }
  if ((m = /^Display (\d+) \(Primary\): (.+)$/.exec(trimmed))) {
    return `Pantalla ${m[1]} (Principal): ${m[2]}`;
  }
  if ((m = /^Display (\d+): (.+)$/.exec(trimmed))) {
    return `Pantalla ${m[1]}: ${m[2]}`;
  }
  if ((m = /^Current DWORD: (.+)$/.exec(trimmed))) {
    return `Valor DWORD actual: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Windows build: (.+)$/.exec(trimmed))) {
    return `Compilación de Windows: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^SwapEffectUpgradeEnable: (.+)$/.exec(trimmed))) {
    return `SwapEffectUpgradeEnable: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^VRROptimizeEnable: (.+)$/.exec(trimmed))) {
    return `VRROptimizeEnable: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Driver version: (.+)$/.exec(trimmed))) {
    return `Versión del driver: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Release date: (.+)$/.exec(trimmed))) {
    return `Fecha de lanzamiento: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Active plan: (.+)$/.exec(trimmed))) {
    return `Plan activo: ${m[1]}`;
  }
  if ((m = /^Scheme GUID: (.+)$/.exec(trimmed))) {
    return `GUID del plan: ${m[1]}`;
  }
  if ((m = /^Maximum processor state \(AC\): (.+)$/.exec(trimmed))) {
    return `Estado máximo del procesador (CA): ${m[1]}`;
  }
  if ((m = /^Chassis type: (.+)$/.exec(trimmed))) {
    return `Tipo de equipo: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Current value: (.+)$/.exec(trimmed))) {
    return `Valor actual: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^VBS status: (.+)$/.exec(trimmed))) {
    return `Estado de VBS: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^HVCI registry flag: (.+)$/.exec(trimmed))) {
    return `Bandera HVCI en registro: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^bcdedit useplatformclock: (.+)$/.exec(trimmed))) {
    return `bcdedit useplatformclock: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Current kernel uptime: (\d+) day\(s\)$/.exec(trimmed))) {
    return `Tiempo activo del kernel: ${m[1]} día(s)`;
  }
  if ((m = /^System managed: (.+)$/.exec(trimmed))) {
    return `Administrado por el sistema: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Live Windows SPI_GETMOUSE: (.+)$/.exec(trimmed))) {
    return `SPI_GETMOUSE en vivo de Windows: ${localizeBackendAuditValue(lang, m[1]!).replace("accel=", "acel=").replace("thresholds", "umbrales")}`;
  }
  if ((m = /^Active startup Run entries checked: (\d+)$/.exec(trimmed))) {
    return `Entradas de inicio Run revisadas: ${m[1]}`;
  }
  if ((m = /^Actual WinSxS size: (.+)$/.exec(trimmed))) {
    return `Tamaño real de WinSxS: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Backups & disabled features: (.+)$/.exec(trimmed))) {
    return `Copias y funciones deshabilitadas: ${m[1]}`;
  }
  if ((m = /^Cache & temporary data: (.+)$/.exec(trimmed))) {
    return `Caché y datos temporales: ${m[1]}`;
  }
  if ((m = /^Reclaimable packages: (.+)$/.exec(trimmed))) {
    return `Paquetes recuperables: ${m[1]}`;
  }
  if ((m = /^Last cleanup: (.+)$/.exec(trimmed))) {
    return `Última limpieza: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Microsoft recommendation: (.+)$/.exec(trimmed))) {
    return `Recomendación de Microsoft: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }
  if ((m = /^Adapter: (.+)$/.exec(trimmed))) {
    return `Adaptador: ${m[1]}`;
  }
  if ((m = /^Negotiated speed: (.+)$/.exec(trimmed))) {
    return `Velocidad negociada: ${m[1]}`;
  }
  if ((m = /^Property: (.+?) = (.+)$/.exec(trimmed))) {
    return `Propiedad: ${m[1]} = ${localizeBackendAuditValue(lang, m[2]!)}`;
  }
  if ((m = /^Drive ([A-Za-z]:) — (.+?) free of (.+?) \(([\d.]+)%\)$/.exec(trimmed))) {
    return `Disco ${m[1]} — ${m[2]} libres de ${m[3]} (${m[4]}%)`;
  }
  if ((m = /^NTFS DisableDeleteNotify: (.+)$/.exec(trimmed))) {
    return `NTFS DisableDeleteNotify: ${localizeBackendAuditValue(lang, m[1]!)}`;
  }

  return line;
}

const AUDIT_STEPS_BY_ID_ES: Record<string, readonly string[]> = {
  ram_xmp: [
    "Reinicia tu PC y entra en la BIOS UEFI (pulsa Supr o F2 al iniciar).",
    "Busca XMP (Intel), EXPO (AMD AM5) o DOCP (ASUS AMD).",
    "Activa el Perfil 1, guarda los cambios y reinicia.",
  ],
  ram_channel: [
    "Apaga y desenchufa el PC de la corriente.",
    "Coloca los módulos de RAM en ranuras de doble canal (normalmente A2 y B2, la 2.ª y 4.ª desde la CPU).",
  ],
  resizable_bar: [
    "Entra en la BIOS UEFI durante el inicio (Supr / F2).",
    "Asegúrate de que CSM esté desactivado (modo UEFI / GPT).",
    "Activa 'Above 4G Decoding' y 'Re-Size BAR Support' (o 'Smart Access Memory').",
    "Guarda la configuración de la BIOS y reinicia.",
  ],
  gpu_pcie_link: [
    "Asegúrate de que la GPU esté instalada en la ranura PCIe x16 superior más cercana a la CPU.",
    "Comprueba si una ranura M.2 NVMe secundaria comparte carriles con el PCIe x16 principal.",
    "Vuelve a encajar firmemente la tarjeta gráfica si ya está en la ranura superior.",
  ],
  monitor_refresh_rate: [
    "Haz clic en 'Abrir Configuración de Windows' abajo para ir directo a Pantalla avanzada.",
    "Selecciona la frecuencia de actualización más alta compatible con tu monitor.",
  ],
  hags: ["Ajuste reversible en 1 clic (toma efecto al reiniciar Windows)."],
  windowed_game_opt: [
    "Mejora reversible en 1 clic del modelo de presentación DirectX.",
  ],
  vrr: ["Recomendado si tu monitor soporta G-Sync o FreeSync."],
  game_dvr: [
    "Desactiva la grabación en segundo plano manteniendo intactos Game Bar y el planificador Ryzen X3D.",
  ],
  nvidia_shader_cache: [
    "Ajuste reversible en 1 clic mediante la API oficial de NVIDIA (establece la caché de shaders global en 10 GB).",
  ],
  nvidia_power_mode: [
    "Ajuste reversible en 1 clic mediante la API oficial de NVIDIA (restaura el modo de energía global a Normal).",
  ],
  gpu_driver_age: [
    "Actualiza desde NVIDIA App, AMD Adrenalin o Intel Graphics Software.",
  ],
  power_plan: [
    "Ajuste reversible en 1 clic que activa el plan Equilibrado con CPU al 100% sin límite (se guarda el plan anterior).",
  ],
  game_mode: ["Ajuste reversible en 1 clic."],
  vbs_hvci: [
    "Haz clic en 'Abrir Configuración de Windows' para abrir Aislamiento del núcleo en Seguridad de Windows.",
    "Desactiva 'Integridad de memoria' si priorizas el máximo de FPS en juegos y luego reinicia.",
  ],
  forced_hpet: [
    "Ajuste reversible en 1 clic que restaura el temporizador por defecto de Windows (requiere reinicio).",
  ],
  fast_startup: [
    "Ajuste reversible en 1 clic (se aplica en el próximo apagado).",
  ],
  pagefile: [
    "Abre Opciones de rendimiento -> Opciones avanzadas -> Memoria virtual -> Cambiar.",
    "Activa 'Administrar automáticamente el tamaño del archivo de paginación para todas las unidades' y reinicia.",
  ],
  mouse_acceleration: ["Ajuste reversible en 1 clic (se aplica al instante)."],
  startup_apps: [
    "Ajuste reversible en 1 clic que desactiva solo launchers/actualizadores no esenciales igual que el Administrador de tareas.",
  ],
  ssd_free_space: [
    "Mantén al menos un 15% de espacio libre en tus SSD del sistema y de juegos.",
    "Usa el Escáner de GhostSweep para eliminar residuos o vacía la Papelera de reciclaje.",
  ],
  ssd_trim: ["Ajuste reversible en 1 clic mediante el servicio de disco de Windows."],
  dism_winsxs: [
    "Haz clic en 'Analizar WinSxS' o 'Ejecutar limpieza DISM' para gestionar paquetes obsoletos de Windows Update.",
    "Es seguro y compatible oficialmente con Windows.",
  ],
  ethernet_link_speed: [
    "Revisa Configuración de Windows -> Red e Internet -> Ethernet (y en Administrador de dispositivos -> Adaptador de red -> Opciones avanzadas -> Velocidad y dúplex = Negociación automática).",
    "Verifica que tu cable Ethernet sea Cat5e o Cat6 y esté conectado a un puerto de 1 Gbps en el router o switch.",
  ],
  nic_power_saving: [
    "Ajuste reversible en 1 clic de la propiedad del adaptador de red.",
  ],
};

export function localizeBackendAuditStep(
  lang: ResolvedLanguage,
  checkId: string,
  stepIndex: number,
  fallbackStep: string,
): string {
  if (lang === "en") return fallbackStep;
  const localizedList = AUDIT_STEPS_BY_ID_ES[checkId];
  if (localizedList && stepIndex < localizedList.length) {
    return localizedList[stepIndex]!;
  }
  return fallbackStep;
}

export function localizeBackendEvidence(
  lang: ResolvedLanguage,
  line: string,
): string {
  if (lang === "en") return line;
  const trimmed = line.trim();
  let m: RegExpExecArray | null;

  if (
    (m =
      /^Knowledge Base: belongs to '(.+?)' \((.+?)\) — not installed on this PC$/.exec(
        trimmed,
      ))
  ) {
    return `Base de firmas: pertenece a '${m[1]}' (${m[2]}) — no está instalado en este PC`;
  }
  if ((m = /^Root location: (.+)$/.exec(trimmed))) {
    return `Ubicación raíz: ${m[1]}`;
  }
  if (trimmed === "Completely empty folder (0 files)") {
    return "Carpeta completamente vacía (0 archivos)";
  }
  if (
    (m = /^(\d+) file\(s\) scanned \((\d+) config\/save file\(s\)\)$/.exec(
      trimmed,
    ))
  ) {
    return `${m[1]} archivo(s) escaneado(s) (${m[2]} de configuración/partidas)`;
  }
  if ((m = /^Detected content: (.+)$/.exec(trimmed))) {
    const tags = m[1]!
      .split(" · ")
      .map((tag) => localizeContentTag(lang, tag.trim()))
      .join(" · ");
    return `Contenido detectado: ${tags}`;
  }
  if ((m = /^Detected extensions: (.+)$/.exec(trimmed))) {
    return `Extensiones detectadas: ${m[1]}`;
  }
  if ((m = /^Inactive for (\d+) days?$/.exec(trimmed))) {
    return `Inactiva durante ${m[1]} días`;
  }
  if ((m = /^Last modified (\d+) day\(s\) ago$/.exec(trimmed))) {
    return `Última modificación hace ${m[1]} día(s)`;
  }
  if (trimmed === "Cryptic name, hidden dot-prefix, or GUID identifier") {
    return "Nombre críptico, prefijo oculto o identificador GUID";
  }
  if (
    (m = /^Contains (\d+) executable\(s\) \(\.exe\) without Uninstall entry$/.exec(
      trimmed,
    ))
  ) {
    return `Contiene ${m[1]} ejecutable(s) (.exe) sin entrada de desinstalación`;
  }
  if ((m = /^Missing executable: (.+)$/.exec(trimmed))) {
    return `Ejecutable inexistente: ${m[1]}`;
  }
  if ((m = /^Missing uninstaller executable: (.+)$/.exec(trimmed))) {
    return `Desinstalador inexistente: ${m[1]}`;
  }
  if ((m = /^Rule ID: (.+)$/.exec(trimmed))) {
    return `ID de regla: ${m[1]}`;
  }
  if ((m = /^Registry key: (.+)$/.exec(trimmed))) {
    return `Clave del registro: ${m[1]}`;
  }
  if ((m = /^Run value: '(.+)'$/.exec(trimmed))) {
    return `Valor de inicio: '${m[1]}'`;
  }
  if ((m = /^Registered executable: (.+)$/.exec(trimmed))) {
    return `Ejecutable registrado: ${m[1]}`;
  }
  if ((m = /^Path not found: (.+)$/.exec(trimmed))) {
    return `Ruta no encontrada: ${m[1]}`;
  }
  if ((m = /^Value '(.+?)' -> Path not found: (.+)$/.exec(trimmed))) {
    return `Valor '${m[1]}' -> Ruta no encontrada: ${m[2]}`;
  }
  if ((m = /^Shortcut: (.+)$/.exec(trimmed))) {
    return `Acceso directo: ${m[1]}`;
  }
  if ((m = /^Missing target \(not found on disk\): (.+)$/.exec(trimmed))) {
    return `Destino inexistente (no encontrado en disco): ${m[1]}`;
  }
  if ((m = /^Temp location: (.+)$/.exec(trimmed))) {
    return `Ubicación temporal: ${m[1]}`;
  }
  if ((m = /^Last activity: (\d+) day\(s\) ago$/.exec(trimmed))) {
    return `Última actividad: hace ${m[1]} día(s)`;
  }
  if ((m = /^(\d+) file\(s\) inside$/.exec(trimmed))) {
    return `${m[1]} archivo(s) dentro`;
  }
  if ((m = /^Unmodified for (\d+) day(?:\(s\)|s?)$/.exec(trimmed))) {
    return `Sin modificar durante ${m[1]} día(s)`;
  }
  if ((m = /^LevelDB\/Chromium rotated log: LOG\.old \((.+)\)$/.exec(trimmed))) {
    return `Log rotado de LevelDB/Chromium: LOG.old (${m[1]})`;
  }
  if ((m = /^Obsolete \.old suffix \((.+)\)$/.exec(trimmed))) {
    return `Archivo obsoleto .old (${m[1]})`;
  }
  if ((m = /^Parent folder: (.+)$/.exec(trimmed))) {
    return `Carpeta contenedora: ${m[1]}`;
  }
  if ((m = /^Matched uninstalled software '(.+)'$/.exec(trimmed))) {
    return `Coincide con el programa desinstalado '${m[1]}'`;
  }
  if ((m = /^Recorded InstallLocation for '(.+?)': (.+)$/.exec(trimmed))) {
    return `Ruta de instalación registrada para '${m[1]}': ${m[2]}`;
  }
  if ((m = /^Location: (.+)$/.exec(trimmed))) {
    return `Ubicación: ${m[1]}`;
  }
  if ((m = /^Post-uninstall targeted sweep for '(.+)'$/.exec(trimmed))) {
    return `Barrido dirigido tras desinstalar '${m[1]}'`;
  }
  if (
    trimmed === "Contains user saves or settings — unchecked by default."
  ) {
    return "Contiene partidas guardadas o ajustes — desmarcado por defecto.";
  }

  return line;
}

export function localizeBackendSubtitle(
  lang: ResolvedLanguage,
  subtitle: string | null,
): string | null {
  if (!subtitle || lang === "en") return subtitle;
  const trimmed = subtitle.trim();
  let m: RegExpExecArray | null;

  if ((m = /^Deleted executable: (.+)$/.exec(trimmed))) {
    return `Ejecutable eliminado: ${m[1]}`;
  }
  if ((m = /^Missing uninstaller: (.+)$/.exec(trimmed))) {
    return `Desinstalador inexistente: ${m[1]}`;
  }
  if ((m = /^Missing startup executable: (.+)$/.exec(trimmed))) {
    return `Ejecutable de inicio inexistente: ${m[1]}`;
  }
  if ((m = /^Broken App Path: (.+)$/.exec(trimmed))) {
    return `Ruta de aplicación rota: ${m[1]}`;
  }
  if ((m = /^Missing path: (.+)$/.exec(trimmed))) {
    return `Ruta inexistente: ${m[1]}`;
  }
  if ((m = /^Broken shortcut → (.+)$/.exec(trimmed))) {
    return `Acceso directo roto → ${m[1]}`;
  }
  if ((m = /^Leftover install folder of (.+)$/.exec(trimmed))) {
    return `Carpeta de instalación residual de ${m[1]}`;
  }
  if ((m = /^Leftover from (.+?) \((.+)\)$/.exec(trimmed))) {
    return `Residuo de ${m[1]} (${m[2]})`;
  }
  return subtitle;
}

export function localizeBackendFindingName(
  lang: ResolvedLanguage,
  name: string,
): string {
  if (lang === "en") return name;
  let m: RegExpExecArray | null;
  if ((m = /^(.+?) \(Ghost Uninstall Entry\)$/.exec(name))) {
    return `${m[1]} (Entrada fantasma de desinstalación)`;
  }
  if ((m = /^Startup: (.+)$/.exec(name))) {
    return `Inicio: ${m[1]}`;
  }
  if ((m = /^Rotated log \(LOG\.old\) — (.+)$/.exec(name))) {
    return `Log rotado (LOG.old) — ${m[1]}`;
  }
  if ((m = /^\.old archive — (.+)$/.exec(name))) {
    return `Archivo .old — ${m[1]}`;
  }
  return name;
}

const BLOAT_NOTES_ES: Record<string, string> = {
  "Preinstalled web-based video editor. Safe to remove if you edit elsewhere or don't use it.":
    "Editor de video web preinstalado. Seguro de eliminar si usas otro editor o no lo utilizas.",
  "Preinstalled Bing News feed app. Safe to remove.":
    "App preinstalada de noticias de Bing. Segura de eliminar.",
  "Preinstalled weather widget app. Safe to remove.":
    "App preinstalada del clima. Segura de eliminar.",
  "Preinstalled Bing web search companion. Safe to remove.":
    "Complemento preinstalado de búsqueda de Bing. Seguro de eliminar.",
  "Preinstalled finance app. Safe to remove.":
    "App preinstalada de finanzas. Segura de eliminar.",
  "Preinstalled sports app. Safe to remove.":
    "App preinstalada de deportes. Segura de eliminar.",
  "Preinstalled ad-supported casual game bundle. Safe to remove.":
    "Paquete de juegos casuales con anuncios preinstalado. Seguro de eliminar.",
  "Preinstalled support troubleshooting app. Safe to remove.":
    "App preinstalada de soporte técnico. Segura de eliminar.",
  "Preinstalled Windows onboarding tips app. Safe to remove.":
    "App preinstalada de consejos de Windows. Segura de eliminar.",
  "Microsoft telemetry/feedback reporting app. Safe to remove.":
    "App de comentarios y telemetría de Microsoft. Segura de eliminar.",
  "Preinstalled offline/Bing maps app. Safe to remove.":
    "App preinstalada de mapas de Bing. Segura de eliminar.",
  "Legacy contacts companion app. Safe to remove.":
    "App heredada de contactos. Segura de eliminar.",
  "Background phone sync app. Safe to remove if you don't link your phone to Windows.":
    "App de sincronización móvil en segundo plano. Segura de eliminar si no vinculas tu teléfono a Windows.",
  "Preinstalled task list app. Safe to remove if unused.":
    "App preinstalada de listas de tareas. Segura de eliminar si no la usas.",
  "Preinstalled automation suite. Safe to remove if you don't run Power Automate flows.":
    "Suite de automatización preinstalada. Segura de eliminar si no usas flujos de Power Automate.",
  "Preinstalled Office web promo launcher. Removing this does not remove installed desktop Office.":
    "Lanzador web promocional de Office. Eliminarlo no borra tu Microsoft Office de escritorio.",
  "Preinstalled Windows music app. Safe to remove if you use VLC/Spotify/other players.":
    "App preinstalada de música de Windows. Segura de eliminar si usas VLC, Spotify u otro reproductor.",
  "Preinstalled Windows video store player. Safe to remove if you use VLC/MPV.":
    "Reproductor de video preinstalado de Windows. Seguro de eliminar si usas VLC o MPV.",
  "Discontinued Cortana assistant package. Completely safe to remove.":
    "Paquete descontinuado de Cortana. Totalmente seguro de eliminar.",
  "Basic preinstalled voice recorder. Safe to remove if unused.":
    "Grabadora de voz básica preinstalada. Segura de eliminar si no la usas.",
  "Preinstalled alarms/timer app. Safe to remove if unused.":
    "App preinstalada de alarmas y temporizador. Segura de eliminar si no la usas.",
  "Legacy Windows Mail & Calendar bundle. Safe to remove.":
    "Paquete heredado de Correo y Calendario. Seguro de eliminar.",
  "Preinstalled web-wrapper Outlook client. Safe to remove if you use browser email or Thunderbird.":
    "Cliente web preinstalado de Outlook. Seguro de eliminar si usas correo en navegador o Thunderbird.",
  "Preinstalled Skype Store app. Safe to remove.":
    "App preinstalada de Skype. Segura de eliminar.",
  "Preinstalled remote desktop assistance tool. Safe to remove if unused.":
    "Herramienta preinstalada de asistencia remota. Segura de eliminar si no la usas.",
};

export function localizeBackendBloatNote(
  lang: ResolvedLanguage,
  note: string,
): string {
  if (lang === "en") return note;
  return BLOAT_NOTES_ES[note.trim()] ?? note;
}

export function localizeBackendPublisher(
  lang: ResolvedLanguage,
  publisher: string,
): string {
  if (lang === "en") return publisher;
  if (publisher === "Microsoft Store (Preinstalled)") {
    return "Microsoft Store (Preinstalada)";
  }
  return publisher;
}

export function localizeBackendAuditMessage(
  lang: ResolvedLanguage,
  message: string,
): string {
  if (lang === "en") return message;
  if (message === "Reverted to previous Windows configuration.") {
    return "Revertido a la configuración anterior de Windows.";
  }
  return message;
}
