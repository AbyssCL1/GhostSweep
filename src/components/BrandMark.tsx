import { useId } from "react";

interface BrandMarkProps {
  className?: string;
}

/**
 * GhostSweep "Zen Sweep Ghost" geometric brand glyph.
 * Matches the desktop app icon (src-tauri/icons/icon.ico) pixel-for-pixel
 * and inherits theme contrast via `currentColor`.
 */
export function BrandMark({ className }: BrandMarkProps) {
  const maskId = useId();

  return (
    <svg
      viewBox="240 156 544 712"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
    >
      <defs>
        <mask id={maskId}>
          <rect x="240" y="156" width="544" height="712" fill="white" />
          <rect x="410" y="346" width="62" height="124" rx="31" fill="black" />
          <rect x="558" y="346" width="62" height="124" rx="31" fill="black" />
          <polygon
            points="152,813.9 1012,310.8 1012,356.8 152,859.9"
            fill="black"
          />
          <polygon
            points="152,927.9 1012,424.8 1012,470.8 152,973.9"
            fill="black"
          />
        </mask>
      </defs>
      <path
        d="M 292 404 A 220 220 0 0 1 732 404 L 732 678.1 C 732 697.1 728 701.1 714 706.6 L 486 840 L 316 840 A 24 24 0 0 1 292 816 Z"
        fill="currentColor"
        mask={`url(#${maskId})`}
      />
    </svg>
  );
}
