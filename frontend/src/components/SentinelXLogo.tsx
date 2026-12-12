interface SentinelXLogoProps {
  size?: number;
  showWordmark?: boolean;
  subtitle?: string;
}

/**
 * Custom SentinelX emblem combining:
 * - Outer containment frame (protection boundary)
 * - Separated upper/lower channel traces (Channel A structured vs Channel B untrusted)
 * - Central provenance node & controlled bridge (evidence-grounded verification)
 */
export function SentinelXLogo({ size = 28, showWordmark = true, subtitle }: SentinelXLogoProps) {
  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <svg
        width={size}
        height={size}
        viewBox="0 0 36 36"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        <rect
          x="2.5"
          y="2.5"
          width="31"
          height="31"
          rx="6"
          stroke="var(--sx-border)"
          strokeWidth="1.25"
        />
        {/* Channel A (upper structured evidence trace) */}
        <path
          d="M9 12.5H27"
          stroke="var(--sx-text)"
          strokeWidth="1.5"
          strokeLinecap="round"
        />
        <circle cx="11.5" cy="12.5" r="2" fill="var(--sx-accent)" />
        {/* Channel B (lower untrusted trace with dashed separation) */}
        <path
          d="M9 23.5H15.5M20.5 23.5H27"
          stroke="var(--sx-muted)"
          strokeWidth="1.5"
          strokeLinecap="round"
        />
        <circle cx="24.5" cy="23.5" r="2" stroke="var(--sx-muted)" strokeWidth="1.25" />
        {/* Controlled provenance gate / verification node */}
        <path
          d="M18 12.5V23.5"
          stroke="var(--sx-accent)"
          strokeWidth="1.25"
          strokeDasharray="2 2"
        />
        <circle
          cx="18"
          cy="18"
          r="3.25"
          fill="var(--sx-surface)"
          stroke="var(--sx-accent)"
          strokeWidth="1.5"
        />
      </svg>
      {showWordmark && (
        <div className="leading-tight">
          <div className="font-editorial text-sm tracking-[0.14em] uppercase text-[var(--sx-text)]">
            SENTINELX
          </div>
          {subtitle && (
            <div className="text-[10px] tracking-wide text-[var(--sx-muted)]">{subtitle}</div>
          )}
        </div>
      )}
    </div>
  );
}
