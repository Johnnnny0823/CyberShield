"use client";

import { Link } from "@/lib/router";
import { useViewMode } from "@/components/AppShell";
import { FindingTable } from "@/components/findings";
import SimpleDashboard from "@/components/SimpleDashboard";
import { ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { KIND_ZH, MODULE_ZH, ORIGIN_ZH, OUTCOME_ZH, SEVERITY_ZH, fmtTime } from "@/lib/labels";
import type { FindingBrief } from "@/lib/types";

interface Dash {
  active_total: number;
  needs_confirmation: number;
  active_by_severity: Record<string, number>;
  active_by_module: Record<string, number>;
  findings_by_status: Record<string, number>;
  findings_by_data_origin: Record<string, number>;
  top_findings: FindingBrief[];
  recent_decisions: {
    outcome: string;
    recommendation: string;
    decided_by: string;
    finding_title: string | null;
    created_at: string;
  }[];
  assets: { total: number; unauthorized: number };
  analyses_by_kind: Record<string, number>;
  open_events: number;
}

const SEVS = ["critical", "high", "medium", "low", "info"];

export default function Dashboard() {
  const { mode } = useViewMode();
  return mode === "simple" ? <SimpleDashboard /> : <ExpertDashboard />;
}

function ExpertDashboard() {
  const { data, error, loading, reload } = useApi<Dash>("/api/dashboard");
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return null;
  const max = Math.max(1, ...SEVS.map((s) => data.active_by_severity[s] ?? 0));
  const simulated = Object.entries(data.findings_by_data_origin).filter(([k]) => k !== "authorized_real");
  return (
    <>
      <PageHeader title="資安總覽" desc="依證據與資產脈絡排序的待處理風險。排序為序位規則，不代表攻擊機率。">
        <Link className="btn" href="/check/message">
          檢查可疑訊息
        </Link>
      </PageHeader>
      {simulated.length > 0 && (
        <div className="notice">
          資料來源提示：{simulated.map(([k, v]) => `${ORIGIN_ZH[k] ?? k} ${v} 筆`).join("、")}。此類資料非真實環境量測。
        </div>
      )}
      <div className="grid cols-4" style={{ marginBottom: 16 }}>
        <div className="stat">
          <div className="num" data-testid="stat-active">
            {data.active_total}
          </div>
          <div className="lbl">待處理風險</div>
        </div>
        <div className="stat">
          <div className="num">{data.needs_confirmation}</div>
          <div className="lbl">待人工確認（證據不足）</div>
        </div>
        <div className="stat">
          <div className="num">{data.open_events}</div>
          <div className="lbl">候選關聯事件</div>
        </div>
        <div className="stat">
          <div className="num">
            {data.assets.total}
            {data.assets.unauthorized > 0 && (
              <small style={{ fontSize: "0.9rem", color: "var(--med)" }}> （{data.assets.unauthorized} 未授權）</small>
            )}
          </div>
          <div className="lbl">企業資產</div>
        </div>
      </div>
      <div className="grid cols-2">
        <section className="card">
          <h2>待處理風險：依嚴重度</h2>
          {SEVS.map((s) => (
            <div
              key={s}
              style={{
                display: "grid",
                gridTemplateColumns: "60px 1fr 40px",
                gap: 8,
                alignItems: "center",
                margin: "6px 0",
              }}
            >
              <span>{SEVERITY_ZH[s]}</span>
              <div className="bar">
                <span
                  style={{
                    width: `${((data.active_by_severity[s] ?? 0) / max) * 100}%`,
                    background: `var(--${s === "critical" ? "crit" : s === "medium" ? "med" : s})`,
                  }}
                />
              </div>
              <span>{data.active_by_severity[s] ?? 0}</span>
            </div>
          ))}
        </section>
        <section className="card">
          <h2>來源模組與分析次數</h2>
          <table>
            <tbody>
              {Object.entries(MODULE_ZH).map(([k, v]) => (
                <tr key={k}>
                  <td>{v}</td>
                  <td>待處理 {data.active_by_module[k] ?? 0}</td>
                </tr>
              ))}
              {Object.entries(data.analyses_by_kind).map(([k, v]) => (
                <tr key={k}>
                  <td className="muted">{KIND_ZH[k] ?? k}</td>
                  <td className="muted">共 {v} 次分析</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>
      <section className="card">
        <h2>優先處理清單（前 10）</h2>
        <FindingTable
          rows={data.top_findings}
          empty="目前沒有待處理風險。可從左側選單提交訊息、Skill、MCP 設定或程式碼進行檢查。"
        />
      </section>
      <section className="card">
        <h2>最近人工決策</h2>
        {data.recent_decisions.length === 0 ? (
          <p className="muted">尚無決策紀錄。</p>
        ) : (
          <table>
            <tbody>
              {data.recent_decisions.map((d, i) => (
                <tr key={i}>
                  <td>{fmtTime(d.created_at)}</td>
                  <td>{OUTCOME_ZH[d.outcome]}</td>
                  <td>{d.finding_title ?? "（事件）"}</td>
                  <td>{d.recommendation}</td>
                  <td>{d.decided_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
