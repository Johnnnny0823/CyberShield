"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import { CONFIDENCE_ZH, ORIGIN_ZH, SEVERITY_ZH, STATUS_ZH } from "@/lib/labels";

export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(async () => {
    if (!path) return;
    setLoading(true);
    try {
      setData(await api<T>(path));
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [path]);
  useEffect(() => {
    // Data fetching on mount / path change is this hook's purpose.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void reload();
  }, [reload]);
  return { data, error, loading, reload, setData };
}

export function SeverityBadge({ s }: { s: string }) {
  return <span className={`badge sev-${s}`}>{SEVERITY_ZH[s] ?? s}</span>;
}

export function StatusBadge({ s }: { s: string }) {
  return <span className={`badge st-${s}`}>{STATUS_ZH[s] ?? s}</span>;
}

export function ConfidenceBadge({ c }: { c: string }) {
  return <span className="badge neutral">信心：{CONFIDENCE_ZH[c] ?? c}</span>;
}

export function OriginBadge({ o }: { o: string }) {
  if (o === "authorized_real") return <span className="badge origin-real">{ORIGIN_ZH[o]}</span>;
  return (
    <span className="badge origin-sim" title="此資料非真實環境量測">
      {ORIGIN_ZH[o] ?? o}
    </span>
  );
}

export function Loading({ label = "載入中…" }: { label?: string }) {
  return (
    <div className="state" role="status" aria-live="polite">
      <span className="spinner" aria-hidden /> {label}
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="state error" role="alert">
      <strong>發生錯誤：</strong>
      {message}
      {onRetry && (
        <button className="btn small ghost" onClick={onRetry}>
          重試
        </button>
      )}
    </div>
  );
}

/** Wide technical tables scroll inside this box on narrow screens instead of widening the whole page.
 *  Focusable + labelled so keyboard users can scroll it too (WCAG 2.1.1, axe scrollable-region-focusable). */
export function TableScroll({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="table-wrap" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="state empty">{children}</div>;
}

export function PageHeader({ title, desc, children }: { title: string; desc?: string; children?: React.ReactNode }) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {desc && <p className="muted">{desc}</p>}
      </div>
      {children && <div className="actions">{children}</div>}
    </header>
  );
}

export function Limitations({ items }: { items: string[] }) {
  if (!items?.length) return null;
  return (
    <div className="limitations">
      <strong>限制與注意事項</strong>
      <ul>
        {items.map((x) => (
          <li key={x}>{x}</li>
        ))}
      </ul>
    </div>
  );
}
