"use client";

import { canWrite, useMe } from "@/components/AppShell";
import { Empty, ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { fmtTime } from "@/lib/labels";

interface AuditResp {
  chain: { valid: boolean; entries_checked: number };
  entries: { id: number; action: string; actor: string; target_type: string; target_id: string; ts: string; details: Record<string, unknown>; entry_hash: string }[];
}

export default function AuditLog() {
  const me = useMe();
  const { data, error, loading, reload } = useApi<AuditResp>(canWrite(me, "admin") ? "/api/audit-logs" : null);
  if (!canWrite(me, "admin")) return <Empty>稽核紀錄僅限管理者以上角色查看。</Empty>;
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return null;
  return (
    <>
      <PageHeader title="稽核紀錄" desc="只能新增、不能修改或刪除（資料庫權限層級強制），並以雜湊鏈串接。" />
      <div className={data.chain.valid ? "notice" : "state error"} data-testid="chain-status">
        雜湊鏈驗證：{data.chain.valid ? "通過" : "失敗（紀錄可能遭竄改）"}（檢查 {data.chain.entries_checked} 筆）
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>時間</th>
              <th>動作</th>
              <th>操作者</th>
              <th>對象</th>
              <th>細節（已遮蔽）</th>
              <th>雜湊</th>
            </tr>
          </thead>
          <tbody>
            {data.entries.map((e) => (
              <tr key={e.id}>
                <td>{fmtTime(e.ts)}</td>
                <td className="mono">{e.action}</td>
                <td>{e.actor}</td>
                <td className="mono">
                  {e.target_type} {e.target_id.slice(0, 8)}
                </td>
                <td className="mono">{JSON.stringify(e.details)}</td>
                <td className="mono">{e.entry_hash}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
