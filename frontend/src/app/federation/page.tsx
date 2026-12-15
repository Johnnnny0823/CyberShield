"use client";

import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { Empty, ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { post } from "@/lib/api";
import { fmtTime } from "@/lib/labels";

interface Round {
  id: string;
  label: string;
  status: string;
  participant_count: number;
  k_min: number;
  nodes: string[];
  modulus: string;
  bound: number;
  totals: Record<string, { total: number; affected_companies: number }> | null;
  alerts: { category: string; total: number; affected_companies: number; rule: string }[];
  error: string;
  created_at: string;
  my_tenant_participated: boolean | null;
  timings_ms?: Record<string, number>;
  bytes_sent?: number;
}

const CAT_ZH: Record<string, string> = {
  phishing: "釣魚／詐騙訊息",
  malicious_url: "可疑網址",
  credential_exposure: "憑證暴露",
  supply_chain: "供應鏈風險",
  ai_tool_risk: "AI 工具風險",
  code_vuln: "程式碼弱點",
};
const STATUS_ZH: Record<string, string> = {
  published: "已發布",
  withheld: "未達最少參與者，不發布",
  aborted: "中止",
  open: "進行中",
};

export default function Federation() {
  const me = useMe();
  const { data, error, loading, reload } = useApi<{ notice: string; rounds: Round[] }>("/api/federation/rounds");
  const [last, setLast] = useState<Round | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  return (
    <>
      <PageHeader
        title="隱私保護企業聯防（研究原型）"
        desc="各企業只送出威脅類別計數的加法秘密份額；三個聚合節點各自只看到隨機份額，重建端只得到跨企業總計。"
      />
      {data && <div className="notice">{data.notice}</div>}
      <section className="card">
        <h2>執行一輪聯防統計</h2>
        <p className="muted">
          參與者：已加入聯防的合成／示範租戶。最少參與者 k_min = 3；任一份額缺失整輪中止，不輸出部分結果。
        </p>
        {canWrite(me, "owner") && (
          <button
            className="btn"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              setErr(null);
              try {
                setLast(await post<Round>("/api/federation/rounds", { label: "UI round", window_days: 7, k_min: 3 }));
                await reload();
              } catch (e) {
                setErr((e as Error).message);
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? "計算中…" : "開始一輪（模擬）"}
          </button>
        )}
        {err && <ErrorBox message={err} />}
        {last && (
          <div data-testid="round-result" style={{ marginTop: 12 }}>
            <p>
              結果：<strong>{STATUS_ZH[last.status] ?? last.status}</strong> · 參與企業 {last.participant_count} · 節點{" "}
              {last.nodes.join("、")}
              {last.bytes_sent !== undefined && ` · 傳送 ${last.bytes_sent.toLocaleString()} bytes`}
            </p>
            {last.timings_ms && (
              <p className="hint">
                耗時（毫秒）：
                {Object.entries(last.timings_ms)
                  .map(([k, v]) => `${k} ${v.toFixed(2)}`)
                  .join("、")}
                （單機量測，非網路部署）
              </p>
            )}
          </div>
        )}
      </section>
      {loading && !data && <Loading />}
      {error && <ErrorBox message={error} onRetry={reload} />}
      {data?.rounds.length === 0 && <Empty>尚未執行任何聯防輪次。</Empty>}
      {data?.rounds.map((r) => (
        <section className="card" key={r.id} data-testid="round">
          <h3>
            {r.label === "UI round" ? "從介面執行的回合" : r.label} · {STATUS_ZH[r.status] ?? r.status}
          </h3>
          <p className="hint">
            {fmtTime(r.created_at)} · 參與 {r.participant_count} 家（k_min {r.k_min}）· 模數 q = {r.modulus} · 每方上界
            B = {r.bound.toLocaleString()} ·{r.my_tenant_participated ? " 本企業有參與" : " 本企業未參與"}
          </p>
          {r.error && <p style={{ color: "var(--med)" }}>{r.error}</p>}
          {r.totals && (
            <table>
              <thead>
                <tr>
                  <th>威脅類別</th>
                  <th>跨企業總計</th>
                  <th>受影響企業數</th>
                  <th>預警</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(r.totals).map(([k, v]) => {
                  const alert = r.alerts.find((a) => a.category === k);
                  return (
                    <tr key={k}>
                      <td>{CAT_ZH[k] ?? k}</td>
                      <td>{v.total}</td>
                      <td>{v.affected_companies}</td>
                      <td>
                        {alert ? (
                          <span className="badge sev-medium" title={alert.rule}>
                            聯防預警
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          <p className="hint">
            預警只代表統計門檻被觸發（{r.alerts[0]?.rule ?? "total≥3 且 affected≥2"}
            ），會把相關發現標為「聯防關注」，但不提升證據信心。
          </p>
        </section>
      ))}
    </>
  );
}
