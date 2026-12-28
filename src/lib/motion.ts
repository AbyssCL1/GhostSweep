/**
 * Motor de Física y Variantes de Movimiento (`motion/react`)
 * Referencia: references/ui-craft.md (Sección 4)
 */

import type { Transition, Variants } from "motion/react";

export const SPRINGS = {
  snappy: {
    type: "spring",
    stiffness: 520,
    damping: 36,
    mass: 0.8,
  },
  smooth: {
    type: "spring",
    stiffness: 380,
    damping: 34,
    mass: 0.9,
  },
  bouncy: {
    type: "spring",
    stiffness: 420,
    damping: 24,
    mass: 0.85,
  },
  gentle: {
    type: "spring",
    stiffness: 260,
    damping: 30,
    mass: 1,
  },
} as const satisfies Record<string, Transition>;

export const EASINGS = {
  out: [0.22, 1, 0.36, 1] as const,
  in: [0.4, 0, 1, 1] as const,
};

export const viewVariants: Variants = {
  initial: { opacity: 0, y: 6 },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.22, ease: EASINGS.out },
  },
  exit: {
    opacity: 0,
    y: -4,
    transition: { duration: 0.14, ease: EASINGS.in },
  },
};

export const popVariants: Variants = {
  initial: { opacity: 0, y: 4, scale: 0.97 },
  animate: {
    opacity: 1,
    y: 0,
    scale: 1,
    transition: SPRINGS.smooth,
  },
  exit: {
    opacity: 0,
    y: 4,
    scale: 0.97,
    transition: { duration: 0.12, ease: EASINGS.in },
  },
};

export const backdropVariants: Variants = {
  initial: { opacity: 0 },
  animate: { opacity: 1, transition: { duration: 0.16, ease: EASINGS.out } },
  exit: { opacity: 0, transition: { duration: 0.12, ease: EASINGS.in } },
};

export const toastVariants: Variants = {
  initial: { opacity: 0, y: -16, scale: 0.96 },
  animate: { opacity: 1, y: 0, scale: 1, transition: SPRINGS.smooth },
  exit: {
    opacity: 0,
    y: -12,
    scale: 0.96,
    transition: { duration: 0.16, ease: EASINGS.in },
  },
};

export const tapPress = {
  scale: 0.97,
  transition: { duration: 0.08, ease: EASINGS.out },
} as const;

export const iconTapPress = {
  scale: 0.92,
  transition: { duration: 0.08, ease: EASINGS.out },
} as const;
