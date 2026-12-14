"use client";

import { useMemo, useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { Empty, ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { AUDIT_ACTION_ZH, AUDIT_DETAIL_ZH, fmtTime, ROLE_ZH, STATUS_ZH } from "@/lib/labels";

interface Entry {
  id: number;
  action: string;
  actor: string;
  target_type: string;
  target_id: string;
  ts: string;
  details: Record<string, unknown>;
  entry_hash: string;
}
interface AuditResp {
  chain: { valid: boolean; entries_checked: number; head_id: number | null; head_hash: string };
  entries: Entry[];
}

const TARGET_ZH: Record<string, string> = {
  user: "成員",
  asset: "資產",
  finding: "發現事項",
  analysis: "分析",
  event: "事件",
  account_token: "一次性連結",
  device_token: "裝置權杖",
  scan_job: "掃描工作",
  tenant: "企業",
  federation_round: "聯防回合",
  explanation: "AI 說明",
  remediation_task: "改善任務",
};

const GROUPS: [string, string][] = [
  ["", "全部"],
  ["auth.", "登入"],
  ["account.", "帳號安全"],
  ["member.", "成員"],
  ["analysis.", "分析"],
  ["asset.", "資產"],
  ["finding.|decision.|event.|task.", "處置決策"],
];

function detailValue(k: string, v: unknown): string {
  if (k === "role" && typeof v === "string") return ROLE_ZH[v] ?? v;
  if (k === "mfa") return v === "totp" ? "驗證器 App" : v === "recovery_code" ? "備用碼" : String(v);
  if (k === "via") return v === "one_time_link" ? "一次性連結" : v === "cli" ? "伺服器指令" : String(v);
  if (typeof v === "boolean") return v ? "是" : "否";
  if (k === "status" && typeof v === "string")
    return STATUS_ZH[v] ?? ({ published: "已發布", aborted: "已中止" } as Record<string, string>)[v] ?? v;
  if (k.endsWith("sha256") && typeof v === "string") return `${v.slice(0, 10)}…`;
  if (v === null || v === undefined || v === "") return "—";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

function Details({ d }: { d: Record<string, unknown> }) {
  const entries = Object.entries(d ?? {});
  if (entries.length === 0) return <span className="muted">—</span>;
  return (
    <ul className="details-list">
      {entries.map(([k, v]) => (
        <li key={k}>
          <span className="k">{AUDIT_DETAIL_ZH[k] ?? k}：</span>
          {detailValue(k, v)}
        </li>
      ))}
    </ul>
  );
}

export default function AuditLog() {
  const me = useMe();
  const { data, error, loading, reload } = useApi<AuditResp>(canWrite(me, "admin") ? "/api/audit-logs" : null);
  const [group, setGroup] = useState("");
  const rows = useMemo(
    () => (data?.entries ?? []).filter((e) => !group || group.split("|").some((g) => e.action.startsWith(g))),
    [data, group],
  );
  if (!canWrite(me, "admin")) return <Empty>稽核紀錄僅限管理者以上角色查看。</Empty>;
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return null;
  return (
    <>
      <PageHeader
        title="稽核紀錄"
        desc="系統中每一個重要操作都會留下紀錄。紀錄只能新增、不能修改或刪除，並以雜湊鏈串接，可檢查是否遭竄改。"
      />
      <div className={data.chain.valid ? "callout" : "state error"} data-testid="chain-status">
        {data.chain.valid ? "✓ " : "⚠ "}
        雜湊鏈驗證：{data.chain.valid ? "通過，紀錄未被竄改" : "失敗（紀錄可能遭竄改）"}（檢查{" "}
        {data.chain.entries_checked} 筆）
        {data.chain.head_hash && (
          <div className="anchor-box">
            <span>
              目前鏈尾（第 {data.chain.head_id} 筆）：
              <code data-testid="head-hash">{data.chain.head_hash.slice(0, 32)}…</code>
            </span>
            <button
              type="button"
              className="btn ghost small"
              onClick={() => void navigator.clipboard.writeText(`${data.chain.head_id}:${data.chain.head_hash}`)}
            >
              複製
            </button>
            <p className="hint">
              資料庫內的檢查無法發現「擁有資料庫管理權限的人把整條鏈重算」。定期把這串複製到資料庫以外的地方（例如寄給自己的信件或紙本），或由系統管理者執行{" "}
              <code>python -m app.cli audit-anchor</code>，日後即可比對。
            </p>
          </div>
        )}
      </div>
      <div className="filter-chips" role="group" aria-label="篩選類型">
        {GROUPS.map(([k, label]) => (
          <button
            key={k}
            type="button"
            className={group === k ? "chip active" : "chip"}
            aria-pressed={group === k}
            onClick={() => setGroup(k)}
          >
            {label}
          </button>
        ))}
        <span className="hint" style={{ marginLeft: "auto" }}>
          顯示最近 {rows.length} 筆
        </span>
      </div>
      <div className="table-wrap" role="region" aria-label="稽核紀錄" tabIndex={0}>
        <table className="audit readable">
          <thead>
            <tr>
              <th className="col-time">時間</th>
              <th className="col-action">動作</th>
              <th className="col-actor">操作者</th>
              <th>對象與細節</th>
              <th className="col-hash">紀錄雜湊</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.id} data-testid="audit-row">
                <td className="nowrap">{fmtTime(e.ts)}</td>
                <td>
                  {AUDIT_ACTION_ZH[e.action] ?? e.action}
                  <span className="sub code-sub">{e.action}</span>
                </td>
                <td>{e.actor}</td>
                <td>
                  {e.target_type && (
                    <div className="sub" style={{ marginTop: 0, marginBottom: 2 }}>
                      {TARGET_ZH[e.target_type] ?? e.target_type}{" "}
                      <span className="code-sub">{e.target_id.slice(0, 8)}</span>
                    </div>
                  )}
                  <Details d={e.details} />
                </td>
                <td>
                  <span className="code-sub" title={e.entry_hash}>
                    {e.entry_hash.slice(0, 12)}…
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
