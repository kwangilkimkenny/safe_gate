import { useEffect, type ReactNode } from "react";
import type { Action, Level } from "../api/types";
import { ApiError } from "../api/client";
import { useI18n } from "../i18n";

export const ACTION_COLOR: Record<Action, string> = {
  ALLOW: "var(--allow)",
  WARN: "var(--warn)",
  MASK: "var(--mask)",
  BLOCK: "var(--block)",
};

// Hex values for charts (recharts needs concrete colors)
export const ACTION_HEX: Record<Action, string> = {
  ALLOW: "#1B6E4F",
  WARN: "#E0A526",
  MASK: "#5E5A7C",
  BLOCK: "#B3261E",
};

// Fixed three-letter codes printed on the stamped action tickets.
const ACTION_CODE: Record<Action, string> = {
  ALLOW: "ALW",
  WARN: "WRN",
  MASK: "MSK",
  BLOCK: "BLK",
};

const LEVEL_ACTION: Record<Level, Action> = {
  LOW: "ALLOW",
  MEDIUM: "WARN",
  HIGH: "MASK",
  CRITICAL: "BLOCK",
};

/**
 * SafeGate mark: a checkpoint seen from above. A square frame, a barrier
 * arm between two posts, and a four-segment bar at the base in the four
 * action signal colours (ALLOW, WARN, MASK, BLOCK).
 */
export function SafeGateMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <rect x="1.25" y="1.25" width="29.5" height="29.5" fill="none" stroke="currentColor" strokeWidth="2.5" />
      <rect x="7.5" y="6.5" width="3.5" height="13" fill="currentColor" />
      <rect x="21" y="6.5" width="3.5" height="13" fill="currentColor" />
      <rect x="7.5" y="11" width="17" height="2.75" fill="currentColor" />
      <rect x="7.5" y="22.5" width="4.25" height="3.5" style={{ fill: "var(--allow)" }} />
      <rect x="11.75" y="22.5" width="4.25" height="3.5" style={{ fill: "var(--warn)" }} />
      <rect x="16" y="22.5" width="4.25" height="3.5" style={{ fill: "var(--mask)" }} />
      <rect x="20.25" y="22.5" width="4.25" height="3.5" style={{ fill: "var(--block)" }} />
    </svg>
  );
}

export function ActionChip({ action, size = "md" }: { action: Action; size?: "sm" | "md" | "lg" }) {
  const { t } = useI18n();
  const known = action in ACTION_CODE;
  return (
    <span className={`chip chip-${size} chip-${known ? action.toLowerCase() : "unknown"}`}>
      <span aria-hidden="true" className="chip-code">
        {known ? ACTION_CODE[action] : "???"}
      </span>
      {action}
      {known && <span className="chip-sub">· {t(`action.${action}`)}</span>}
    </span>
  );
}

export function LevelChip({ level }: { level: Level }) {
  const { tf } = useI18n();
  const a = LEVEL_ACTION[level] ?? "ALLOW";
  return (
    <span className={`chip chip-sm chip-outline chip-outline-${a.toLowerCase()}`}>
      {level} · {tf(`level.${level}`, level)}
    </span>
  );
}

export function Spinner({ size = 18 }: { size?: number }) {
  return <span className="spinner" style={{ width: size, height: size }} role="status" aria-label="loading" />;
}

export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const { t } = useI18n();
  const network = error instanceof ApiError && error.network;
  const forbidden = error instanceof ApiError && error.status === 403;
  const msg = network
    ? t("err.network")
    : forbidden
      ? t("auth.forbidden")
      : `${t("err.generic")}: ${error instanceof Error ? error.message : String(error)}`;
  return (
    <div className="error-box" role="alert">
      <span className="error-icon" aria-hidden="true">
        !
      </span>
      <div className="grow">{msg}</div>
      {onRetry && (
        <button className="btn btn-ghost btn-sm" onClick={onRetry}>
          {t("common.retry")}
        </button>
      )}
    </div>
  );
}

export function Card({
  title,
  children,
  right,
  className = "",
}: {
  title?: ReactNode;
  children: ReactNode;
  right?: ReactNode;
  className?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {(title || right) && (
        <header className="card-head">
          {title && <h2 className="card-title">{title}</h2>}
          {right}
        </header>
      )}
      {children}
    </section>
  );
}

export function Bar({
  value,
  color = "var(--accent)",
  label,
  showValue = true,
}: {
  value: number;
  color?: string;
  label: string;
  showValue?: boolean;
}) {
  const v = clamp01(value);
  return (
    <div className="bar-row">
      <span className="bar-label">{label}</span>
      <div className="bar-track" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={1} aria-valuenow={v}>
        <div className="bar-fill" style={{ width: `${v * 100}%`, background: color }} />
      </div>
      {showValue && <span className="bar-value mono">{fmt(value)}</span>}
    </div>
  );
}

export interface ToastMsg {
  kind: "ok" | "err";
  text: string;
}

export function Toast({ toast, onClose }: { toast: ToastMsg | null; onClose: () => void }) {
  useEffect(() => {
    if (!toast) return;
    const id = setTimeout(onClose, 3500);
    return () => clearTimeout(id);
  }, [toast, onClose]);
  if (!toast) return null;
  return (
    <div className={`toast toast-${toast.kind}`} role="status" aria-live="polite">
      <span aria-hidden="true" className="toast-tag">{toast.kind === "ok" ? "OK" : "ERR"}</span> {toast.text}
    </div>
  );
}

export function clamp01(v: unknown): number {
  const n = typeof v === "number" && isFinite(v) ? v : 0;
  return Math.max(0, Math.min(1, n));
}

export function fmt(v: unknown, digits = 2): string {
  return typeof v === "number" && isFinite(v) ? v.toFixed(digits) : "—";
}

export function pct(v: unknown, digits = 1): string {
  return typeof v === "number" && isFinite(v) ? `${(v * 100).toFixed(digits)}%` : "—";
}

export function ms(v: unknown): string {
  if (typeof v !== "number" || !isFinite(v)) return "—";
  return v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${v.toFixed(1)} ms`;
}
