"use client";

import { Link } from "@/lib/router";
import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import Graph, { type GEdge, type GNode } from "@/components/Graph";
import { Empty, ErrorBox, Loading, PageHeader, TableScroll, useApi } from "@/components/ui";
import { post } from "@/lib/api";
import { EVENT_STATUS_ZH, fmtTime } from "@/lib/labels";
import type { Asset } from "@/lib/types";

interface Ev {
  id: string;
  title: string;
  kind: string;
  status: string;
  basis: { rule: string; modules?: string[] };
  finding_ids: string[];
  window_start: string;
  window_end: string;
}

const RULE_ZH: Record<string, string> = {
  E1: "相同指標重複出現",
  E2: "同一資產多來源風險",
  E3: "釣魚索取憑證 + 憑證暴露",
};

export default function Events() {
  const me = useMe();
  const events = useApi<Ev[]>("/api/events");
  const assets = useApi<Asset[]>("/api/assets");
  const [center, setCenter] = useState("");
  const graph = useApi<{ nodes: GNode[]; edges: GEdge[] }>(
    `/api/graph?limit=200${center ? `&center=${encodeURIComponent(center)}&depth=2` : ""}`,
  );
  const [busy, setBusy] = useState(false);

  return (
    <>
      <PageHeader
        title="事件關聯與風險關聯圖"
        desc="系統依時間窗、資產與指標建立「候選」事件；所有關聯皆為推論，需人工確認。"
      >
        {canWrite(me) && (
          <button
            className="btn"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await post("/api/events/correlate");
                await events.reload();
                await graph.reload();
              } finally {
                setBusy(false);
              }
            }}
          >
            重新關聯分析
          </button>
        )}
      </PageHeader>
      <section className="card">
        <h2>候選事件</h2>
        {events.loading && !events.data && <Loading />}
        {events.error && <ErrorBox message={events.error} />}
        {events.data?.length === 0 && <Empty>目前沒有候選事件。</Empty>}
        {!!events.data?.length && (
          <TableScroll label="候選事件">
            <table>
              <thead>
                <tr>
                  <th>事件</th>
                  <th>關聯規則</th>
                  <th>發現數</th>
                  <th>時間窗</th>
                  <th>狀態</th>
                </tr>
              </thead>
              <tbody>
                {events.data.map((e) => (
                  <tr key={e.id} data-testid="event-row">
                    <td>
                      <Link href={`/events/${e.id}`}>{e.title}</Link>
                    </td>
                    <td>
                      {RULE_ZH[e.basis.rule] ?? e.basis.rule} <span className="badge obs-inference">推論</span>
                    </td>
                    <td>{e.finding_ids.length}</td>
                    <td className="hint">
                      {fmtTime(e.window_start)} – {fmtTime(e.window_end)}
                    </td>
                    <td>{EVENT_STATUS_ZH[e.status] ?? e.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
      </section>
      <section className="card">
        <div className="row" style={{ alignItems: "center" }}>
          <h2 style={{ margin: 0 }}>企業資安關聯圖</h2>
          <div>
            <select aria-label="以資產為中心" value={center} onChange={(e) => setCenter(e.target.value)}>
              <option value="">最近的關聯</option>
              {(assets.data ?? []).map((a) => (
                <option key={a.id} value={`asset:${a.id}`}>
                  以資產為中心：{a.name}
                </option>
              ))}
            </select>
          </div>
        </div>
        {graph.loading && !graph.data && <Loading />}
        {graph.error && <ErrorBox message={graph.error} />}
        {graph.data &&
          (graph.data.nodes.length ? (
            <Graph nodes={graph.data.nodes} edges={graph.data.edges} />
          ) : (
            <Empty>尚無關聯資料。</Empty>
          ))}
      </section>
    </>
  );
}
