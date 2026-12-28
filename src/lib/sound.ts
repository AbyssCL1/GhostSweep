/**
 * AKN UI — Motor de Audio Sintetizado vía Web Audio API (cero archivos externos)
 * Referencia: references/design-kit.md (Sección 8)
 */

export type SoundName =
  | "tap"
  | "select"
  | "toggleOn"
  | "toggleOff"
  | "open"
  | "close"
  | "success"
  | "error"
  | "notice"
  | "remove"
  | "undo"
  | "copy"
  | "tick";

export interface SoundSettings {
  enabled: boolean;
  volume: number;
}

const isCoarsePointer = (): boolean => {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(pointer: coarse)").matches;
};

const settings: SoundSettings = {
  enabled: !isCoarsePointer(),
  volume: 0.55,
};

let audioCtx: AudioContext | null = null;
let suspendTimer: ReturnType<typeof setTimeout> | null = null;
const SUSPEND_IDLE_MS = 2000;

export function getSoundSettings(): Readonly<SoundSettings> {
  return { ...settings };
}

export function setSoundSettings(next: Partial<SoundSettings>): void {
  if (typeof next.enabled === "boolean") {
    settings.enabled = next.enabled;
  }
  if (typeof next.volume === "number" && Number.isFinite(next.volume)) {
    settings.volume = Math.min(1, Math.max(0, next.volume));
  }
}

function getContext(): AudioContext | null {
  if (typeof window === "undefined") return null;
  const Ctor =
    window.AudioContext ??
    (window as unknown as { webkitAudioContext?: typeof AudioContext })
      .webkitAudioContext;
  if (!Ctor) return null;

  if (!audioCtx) {
    audioCtx = new Ctor();
  }
  if (audioCtx.state === "suspended") {
    void audioCtx.resume().catch(() => undefined);
  }

  if (suspendTimer) clearTimeout(suspendTimer);
  suspendTimer = setTimeout(() => {
    if (audioCtx && audioCtx.state === "running") {
      void audioCtx.suspend().catch(() => undefined);
    }
  }, SUSPEND_IDLE_MS);

  return audioCtx;
}

function tone(
  ctx: AudioContext,
  freqStart: number,
  freqEnd: number,
  durationSec: number,
  gainPeak: number,
  type: OscillatorType = "sine",
  offsetSec = 0,
): void {
  const now = ctx.currentTime + offsetSec;
  const osc = ctx.createOscillator();
  const gain = ctx.createGain();

  osc.type = type;
  osc.frequency.setValueAtTime(freqStart, now);
  if (freqEnd !== freqStart) {
    osc.frequency.exponentialRampToValueAtTime(
      Math.max(20, freqEnd),
      now + durationSec,
    );
  }

  const level = Math.max(0.0001, gainPeak * settings.volume);
  gain.gain.setValueAtTime(0.0001, now);
  gain.gain.exponentialRampToValueAtTime(level, now + 0.006);
  gain.gain.exponentialRampToValueAtTime(0.0001, now + durationSec);

  osc.connect(gain);
  gain.connect(ctx.destination);

  osc.start(now);
  osc.stop(now + durationSec + 0.01);
}

export function playSound(name: SoundName): void {
  if (!settings.enabled || settings.volume <= 0) return;
  const ctx = getContext();
  if (!ctx) return;

  switch (name) {
    case "tap":
      tone(ctx, 520, 360, 0.04, 0.09, "triangle");
      break;
    case "tick":
      tone(ctx, 900, 720, 0.022, 0.05, "sine");
      break;
    case "select":
      tone(ctx, 640, 780, 0.055, 0.08, "sine");
      break;
    case "toggleOn":
      tone(ctx, 480, 720, 0.07, 0.09, "sine");
      break;
    case "toggleOff":
      tone(ctx, 620, 420, 0.07, 0.08, "sine");
      break;
    case "open":
      tone(ctx, 360, 560, 0.09, 0.07, "sine");
      break;
    case "close":
      tone(ctx, 520, 320, 0.08, 0.07, "sine");
      break;
    case "success":
      tone(ctx, 523.25, 523.25, 0.08, 0.09, "sine", 0);
      tone(ctx, 659.25, 659.25, 0.11, 0.09, "sine", 0.07);
      break;
    case "error":
      tone(ctx, 260, 200, 0.11, 0.11, "triangle", 0);
      tone(ctx, 200, 150, 0.13, 0.1, "triangle", 0.09);
      break;
    case "notice":
      tone(ctx, 587.33, 659.25, 0.09, 0.08, "sine");
      break;
    case "remove":
      tone(ctx, 380, 190, 0.1, 0.09, "triangle");
      break;
    case "undo":
      tone(ctx, 560, 440, 0.06, 0.08, "sine", 0);
      tone(ctx, 440, 620, 0.07, 0.08, "sine", 0.055);
      break;
    case "copy":
      tone(ctx, 740, 880, 0.045, 0.07, "sine");
      tone(ctx, 980, 1080, 0.05, 0.06, "sine", 0.045);
      break;
  }
}
