import React, { useEffect } from "react";
import { AlertCircle, Inbox, Loader2, X } from "lucide-react";

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between pb-4 mb-5 border-b border-[var(--sx-border-subtle)]">
      <div>
        <h1 className="font-editorial text-2xl tracking-tight text-[var(--sx-text)]">{title}</h1>
        {subtitle && <p className="mt-1 text-xs text-[var(--sx-muted)] max-w-2xl">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function MetricDisplay({
  label,
  value,
  sublabel,
}: {
  label: string;
  value: string | number | null | undefined;
  sublabel?: string;
}) {
  const display = value === null || value === undefined || value === "" ? "N/A" : String(value);
  return (
    <div className="rounded-md border border-[var(--sx-border-subtle)] bg-[var(--sx-surface)] px-4 py-3">
      <div className="text-[10px] font-medium uppercase tracking-[0.1em] text-[var(--sx-muted)]">{label}</div>
      <div className="mt-1.5 font-editorial text-2xl tabular-nums text-[var(--sx-text)]">{display}</div>
      {sublabel && <div className="mt-0.5 text-[11px] text-[var(--sx-muted)] tabular-nums">{sublabel}</div>}
    </div>
  );
}

export type PillTone = "neutral" | "accent" | "critical" | "high" | "medium" | "low" | "info";

const PILL_STYLES: Record<PillTone, string> = {
  neutral: "border-[var(--sx-border-subtle)] text-[var(--sx-muted)] bg-[var(--sx-surface-secondary)]",
  accent: "border-[var(--sx-accent)] text-[var(--sx-accent)] bg-[var(--sx-accent-soft)]",
  critical: "border-[var(--sx-critical)] text-[var(--sx-critical)] bg-transparent",
  high: "border-[var(--sx-high)] text-[var(--sx-high)] bg-transparent",
  medium: "border-[var(--sx-medium)] text-[var(--sx-medium)] bg-transparent",
  low: "border-[var(--sx-low)] text-[var(--sx-low)] bg-transparent",
  info: "border-[var(--sx-info)] text-[var(--sx-info)] bg-transparent",
};

export function StatusPill({ label, tone = "neutral" }: { label: string; tone?: PillTone }) {
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full border text-[11px] font-medium tracking-wide ${PILL_STYLES[tone]}`}
    >
      {label}
    </span>
  );
}

export function SeverityIndicator({ severity }: { severity: string }) {
  const norm = (severity || "info").toLowerCase();
  const tone: PillTone =
    norm === "critical"
      ? "critical"
      : norm === "high"
        ? "high"
        : norm === "medium"
          ? "medium"
          : norm === "low"
            ? "low"
            : "info";
  return <StatusPill label={norm.toUpperCase()} tone={tone} />;
}

export function ProvenanceBadge({ category }: { category: string }) {
  const norm = (category || "unknown").toLowerCase();
  const tone: PillTone =
    norm.includes("external") || norm.includes("untrusted")
      ? "high"
      : norm.includes("collector") || norm.includes("system")
        ? "accent"
        : "neutral";
  return <StatusPill label={category} tone={tone} />;
}

export function LoadingState({ message = "Loading data..." }: { message?: string }) {
  return (
    <div className="flex items-center justify-center gap-2.5 py-10 text-xs text-[var(--sx-muted)] border border-[var(--sx-border-subtle)] rounded-md bg-[var(--sx-surface)]">
      <Loader2 className="w-4 h-4 animate-spin text-[var(--sx-accent)]" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-10 px-6 border border-[var(--sx-border-subtle)] rounded-md bg-[var(--sx-surface)]">
      <Inbox className="w-6 h-6 text-[var(--sx-muted)] mb-2" />
      <div className="text-sm font-medium text-[var(--sx-text)]">{title}</div>
      <p className="mt-1 text-xs text-[var(--sx-muted)] max-w-md">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({
  title = "Request failed",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="flex items-start justify-between gap-4 p-4 border border-[var(--sx-critical)] rounded-md bg-[var(--sx-surface)] text-xs">
      <div className="flex items-start gap-2.5">
        <AlertCircle className="w-4 h-4 text-[var(--sx-critical)] shrink-0 mt-0.5" />
        <div>
          <div className="font-medium text-[var(--sx-text)]">{title}</div>
          <div className="mt-0.5 text-[var(--sx-muted)]">{message}</div>
        </div>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="px-3 py-1 rounded border border-[var(--sx-border)] text-[var(--sx-text)] hover:bg-[var(--sx-surface-secondary)] shrink-0"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
}: {
  columns: { key: string; header: string; render: (row: T) => React.ReactNode; align?: "left" | "right" }[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
}) {
  return (
    <div className="w-full overflow-x-auto border border-[var(--sx-border-subtle)] rounded-md bg-[var(--sx-surface)]">
      <table className="w-full text-xs text-left border-collapse">
        <thead>
          <tr className="border-b border-[var(--sx-border-subtle)] bg-[var(--sx-surface-secondary)]">
            {columns.map((c) => (
              <th
                key={c.key}
                className={`px-3.5 py-2.5 text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--sx-muted)] ${
                  c.align === "right" ? "text-right" : "text-left"
                }`}
              >
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr
              key={rowKey(r)}
              onClick={onRowClick ? () => onRowClick(r) : undefined}
              className={`border-b border-[var(--sx-border-subtle)] last:border-b-0 ${
                onRowClick ? "cursor-pointer hover:bg-[var(--sx-surface-secondary)]" : ""
              }`}
            >
              {columns.map((c) => (
                <td
                  key={c.key}
                  className={`px-3.5 py-2.5 text-[var(--sx-text)] ${c.align === "right" ? "text-right tabular-nums" : ""}`}
                >
                  {c.render(r)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Drawer({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/35">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="w-full max-w-lg h-full bg-[var(--sx-surface)] border-l border-[var(--sx-border)] flex flex-col sx-enter"
      >
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--sx-border-subtle)]">
          <h2 className="font-editorial text-base text-[var(--sx-text)]">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close panel"
            className="p-1.5 rounded-full border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-text)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  );
}

export function Modal({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
      <div className="w-full max-w-lg rounded-md border border-[var(--sx-border)] bg-[var(--sx-surface)] sx-enter">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--sx-border-subtle)]">
          <h2 className="font-editorial text-base text-[var(--sx-text)]">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 rounded-full border border-[var(--sx-border-subtle)] text-[var(--sx-muted)] hover:text-[var(--sx-text)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}
