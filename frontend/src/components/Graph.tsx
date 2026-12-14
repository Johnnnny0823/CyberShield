"use client";

// Deterministic layered layout: one column per node type. Edges drawn solid for observed facts,
// dashed for inferences (ADR-006: every edge is either evidenced or marked as inference).

import { useRouter } from "@/lib/router";

export interface GNode {
  id: string;
  type: string;
  label: string;
  severity?: string;
}
export interface GEdge {
  source: string;
  target: string;
  relation: string;
  observation: string;
}

const COLUMNS = ["analysis", "event", "finding", "asset", "indicator"];
const TYPE_ZH: Record<string, string> = {
  analysis: "分析",
  event: "事件",
  finding: "發現",
  asset: "資產",
  indicator: "指標",
};
const COLOR: Record<string, string> = {
  analysis: "#6c7a89",
  event: "#7d3c98",
  finding: "#c0392b",
  asset: "#1f5fbf",
  indicator: "#b9770e",
};

export default function Graph({ nodes, edges }: { nodes: GNode[]; edges: GEdge[] }) {
  const router = useRouter();
  const colW = 230;
  const rowH = 34;
  const byType: Record<string, GNode[]> = {};
  for (const n of nodes) (byType[n.type] ??= []).push(n);
  const pos: Record<string, { x: number; y: number }> = {};
  const used = COLUMNS.filter((c) => byType[c]?.length);
  used.forEach((t, ci) => byType[t].forEach((n, ri) => (pos[n.id] = { x: 20 + ci * colW, y: 40 + ri * rowH })));
  const height = 60 + Math.max(1, ...used.map((t) => byType[t].length)) * rowH;
  const width = 40 + used.length * colW;
  const go = (n: GNode) => {
    const [t, id] = n.id.split(":");
    if (t === "finding") router.push(`/findings/${id}`);
    else if (t === "event") router.push(`/events/${id}`);
    else if (t === "analysis") router.push(`/analyses/${id}`);
  };
  return (
    <div style={{ overflowX: "auto" }} role="region" aria-label="風險關聯圖（可左右捲動）" tabIndex={0}>
      <svg width={width} height={height} role="img" aria-label="風險關聯圖" data-testid="graph">
        {used.map((t, ci) => (
          <text key={t} x={20 + ci * colW} y={18} fontSize={12} fill="#5b6676" fontWeight={700}>
            {TYPE_ZH[t] ?? t}（{byType[t].length}）
          </text>
        ))}
        {edges.map((e, i) => {
          const a = pos[e.source];
          const b = pos[e.target];
          if (!a || !b) return null;
          return (
            <line
              key={i}
              x1={a.x + 190}
              y1={a.y}
              x2={b.x}
              y2={b.y}
              stroke={e.observation === "fact" ? "#9fb3cc" : "#e0b46b"}
              strokeDasharray={e.observation === "fact" ? undefined : "4 3"}
            >
              <title>
                {e.relation}（{e.observation === "fact" ? "觀測" : "推論"}）
              </title>
            </line>
          );
        })}
        {nodes.map((n) => {
          const p = pos[n.id];
          if (!p) return null;
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`} style={{ cursor: "pointer" }} onClick={() => go(n)}>
              <circle r={5} cx={0} cy={0} fill={COLOR[n.type] ?? "#999"} />
              <text x={10} y={4} fontSize={12} fill="#1b2430">
                {n.label.length > 26 ? n.label.slice(0, 25) + "…" : n.label}
              </text>
              <title>{n.label}</title>
            </g>
          );
        })}
      </svg>
      <p className="hint">實線：觀測事實；虛線：推論（需人工確認）。點選發現或事件可開啟詳細頁。</p>
    </div>
  );
}
