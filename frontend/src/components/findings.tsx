"use client";

import { Link } from "@/lib/router";
import { KIND_ZH, MODULE_ZH, fmtTime } from "@/lib/labels";
import type { Analysis, Asset, FindingBrief } from "@/lib/types";
import { Empty, Limitations, OriginBadge, SeverityBadge, StatusBadge, useApi } from "./ui";

export function FindingTable({ rows, empty = "目前沒有發現事項。" }: { rows: FindingBrief[]; empty?: string }) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>優先</th>
            <th>嚴重度</th>
            <th>發現事項</th>
            <th>來源</th>
            <th>狀態</th>
            <th>資料來源</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => (
            <tr key={f.id} data-testid="finding-row">
              <td className="prio">{f.priority}</td>
              <td>
                <SeverityBadge s={f.severity} />
              </td>
              <td>
                <Link href={`/findings/${f.id}`}>{f.title}</Link>
                <div className="hint mono">
                  {f.rule_id}
                  {f.category === "quality" && " · 程式碼品質"}
                  {f.federation_flag && " · 聯防關注"}
                </div>
              </td>
              <td>{MODULE_ZH[f.source_module] ?? f.source_module}</td>
              <td>
                <StatusBadge s={f.status} />
              </td>
              <td>
                <OriginBadge o={f.data_origin} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AnalysisResult({ a }: { a: Analysis }) {
  const sec = (a.findings ?? []).filter((f) => f.category !== "quality");
  const qual = (a.findings ?? []).filter((f) => f.category === "quality");
  return (
    <section className="card" data-testid="analysis-result">
      <div className="row" style={{ alignItems: "center" }}>
        <div>
          <h2 style={{ margin: 0 }}>
            {KIND_ZH[a.kind] ?? a.kind}結果：
            <SeverityBadge s={a.summary.level} />
          </h2>
          <p className="hint">
            {fmtTime(a.created_at)} · 輸入雜湊 <span className="mono">{a.input_sha256.slice(0, 16)}…</span> ·{" "}
            <OriginBadge o={a.data_origin} />
          </p>
        </div>
        <div style={{ textAlign: "right" }}>
          <Link href={`/analyses/${a.id}`}>完整結果頁 →</Link>
        </div>
      </div>
      {a.summary.level === "no_known_indicator" && (
        <p>
          <strong>未偵測到已知風險特徵。</strong>這不代表安全，請參考下方限制。
        </p>
      )}
      <Limitations items={a.summary.limitations} />
      <h3>資安發現（{sec.length}）</h3>
      <FindingTable rows={sec} empty="沒有命中資安規則。" />
      {qual.length > 0 && (
        <>
          <h3 style={{ marginTop: 16 }}>程式碼品質（{qual.length}，與資安分開呈現）</h3>
          <FindingTable rows={qual} />
        </>
      )}
    </section>
  );
}

export function AssetSelect({
  value,
  onChange,
  filter,
  required,
  id,
}: {
  value: string;
  onChange: (v: string) => void;
  filter?: (a: Asset) => boolean;
  required?: boolean;
  /** When set, the page's own <label htmlFor> names the control instead of the generic aria-label. */
  id?: string;
}) {
  const { data } = useApi<Asset[]>("/api/assets");
  const rows = (data ?? []).filter(filter ?? (() => true));
  return (
    <select
      id={id}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      required={required}
      aria-label={id ? undefined : "關聯資產"}
    >
      <option value="">{required ? "請選擇資產" : "（不關聯資產）"}</option>
      {rows.map((a) => (
        <option key={a.id} value={a.id}>
          {a.name}
          {a.authorized ? "" : "（未授權）"}
        </option>
      ))}
    </select>
  );
}

export function OriginSelect({ value, onChange, id }: { value: string; onChange: (v: string) => void; id?: string }) {
  return (
    <select id={id} value={value} onChange={(e) => onChange(e.target.value)} aria-label={id ? undefined : "資料來源"}>
      <option value="authorized_real">授權實際資料</option>
      <option value="synthetic">合成資料（測試）</option>
      <option value="demo">示範資料</option>
    </select>
  );
}
