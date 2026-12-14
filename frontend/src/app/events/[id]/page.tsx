"use client";

import { useParams } from "@/lib/router";
import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { FindingTable } from "@/components/findings";
import { ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { post } from "@/lib/api";
import { EVENT_STATUS_ZH, OUTCOME_ZH, fmtTime } from "@/lib/labels";
import type { FindingBrief } from "@/lib/types";

interface EvDetail {
  id: string;
  title: string;
  status: string;
  kind: string;
  basis: Record<string, unknown>;
  findings: FindingBrief[];
  decisions: {
    id: string;
    recommendation: string;
    outcome: string;
    rationale: string;
    decided_by: string;
    created_at: string;
  }[];
}

export default function EventPage() {
  const { id } = useParams<{ id: string }>();
  const me = useMe();
  const { data, error, loading, reload } = useApi<EvDetail>(`/api/events/${id}`);
  const [rec, setRec] = useState("");
  const [status, setStatus] = useState("confirmed");
  const [err, setErr] = useState<string | null>(null);
  if (loading && !data) return <Loading />;
  if (error)
    return (
      <>
        <PageHeader title="無法開啟這筆事件" desc="資料可能不存在、已被刪除，或不屬於你目前所在的企業。" />
        <ErrorBox message={error} onRetry={reload} />
      </>
    );
  if (!data) return null;
  return (
    <>
      <PageHeader
        title={data.title}
        desc={`類型：${data.kind === "candidate" ? "候選事件（推論）" : "人工確認"} · 狀態：${EVENT_STATUS_ZH[data.status] ?? data.status}`}
      />
      <section className="card">
        <h2>關聯依據</h2>
        <pre>{JSON.stringify(data.basis, null, 2)}</pre>
        <p className="hint">候選關聯只代表時間或指標上的共現，不證明因果或同一攻擊者。</p>
      </section>
      <section className="card">
        <h2>相關發現事項</h2>
        <FindingTable rows={data.findings} />
      </section>
      <section className="card">
        <h2>人工判定</h2>
        {err && <ErrorBox message={err} />}
        {canWrite(me) && (
          <form
            className="row"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await post(`/api/events/${data.id}/decisions`, { recommendation: rec, outcome: "approved", status });
                setRec("");
                await reload();
              } catch (x) {
                setErr((x as Error).message);
              }
            }}
          >
            <div style={{ flex: 3 }}>
              <label htmlFor="ev-rec">處置／判定說明</label>
              <input id="ev-rec" type="text" value={rec} onChange={(e) => setRec(e.target.value)} required />
            </div>
            <div>
              <label htmlFor="ev-status">判定</label>
              <select id="ev-status" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="confirmed">確認相關</option>
                <option value="dismissed">不相關</option>
                <option value="open">維持待查</option>
              </select>
            </div>
            <div style={{ flex: "0 0 auto" }}>
              <button className="btn" type="submit">
                記錄
              </button>
            </div>
          </form>
        )}
        <table style={{ marginTop: 12 }}>
          <tbody>
            {data.decisions.map((d) => (
              <tr key={d.id}>
                <td>{fmtTime(d.created_at)}</td>
                <td>{OUTCOME_ZH[d.outcome]}</td>
                <td>{d.recommendation}</td>
                <td>{d.decided_by}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}
