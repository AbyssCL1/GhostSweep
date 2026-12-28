/**
 * AKN UI — Utilidades y Hooks Base Obligatorios
 * Referencia: references/design-kit.md
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/** Combina clases Tailwind sin colisiones de especificidad. */
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

/**
 * Retrasa la aparición de un estado de carga (Skeleton) para evitar parpadeos
 * en respuestas rápidas (< 150 ms).
 */
export function useDelayed(active: boolean, delayMs = 150): boolean {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (!active) {
      setVisible(false);
      return;
    }
    const timer = setTimeout(() => setVisible(true), delayMs);
    return () => clearTimeout(timer);
  }, [active, delayMs]);

  return visible;
}

/**
 * Gestiona el destello breve de estado "Guardado" (1600 ms por defecto) en SaveButton.
 */
export function useSavedFlash(durationMs = 1600): {
  saved: boolean;
  trigger: () => void;
  reset: () => void;
} {
  const [saved, setSaved] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const reset = useCallback(() => {
    if (timerRef.current) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setSaved(false);
  }, []);

  const trigger = useCallback(() => {
    reset();
    setSaved(true);
    timerRef.current = setTimeout(() => {
      setSaved(false);
      timerRef.current = null;
    }, durationMs);
  }, [durationMs, reset]);

  useEffect(() => reset, [reset]);

  return { saved, trigger, reset };
}
