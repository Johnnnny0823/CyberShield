"use client";

import { Link } from "@/lib/router";
import { useState } from "react";
import { TASK_STATUS_CLASS, type Task } from "@/components/RemediationCard";
import { Empty, ErrorBox, Loading, PageHeader, SeverityBadge, useApi } from "@/components/ui";

const SCOPES: [string, string][] = [
  ["mine", "指派給我的"],
  ["open", "所有未結案"],
  ["all", "全部（含已結案）"],
];

export default function Tasks() {
  const [scope, setScope] = useState("mine");
  const { data, error, loading, reload } = useApi<Task[]>(`/api/tasks?scope=${scope}`);
  return (
    <>
      <PageHeader
        title="改善任務"
        desc="每個任務都有負責人、步驟與期限。完成需要驗證：可重新掃描的由系統比對，無法重新掃描的由另一位管理者確認。"
      />
      <div className="filter-chips" role="group" aria-label="任務範圍">
        {SCOPES.map(([k, label]) => (
          <button
            key={k}
            type="button"
            className={scope === k ? "chip active" : "chip"}
            aria-pressed={scope === k}
            onClick={() => setScope(k)}
          >
            {label}
          </button>
        ))}
      </div>
      {loading && !data && <Loading />}
      {error && <ErrorBox message={error} onRetry={reload} />}
      {data && data.length === 0 && (
        <Empty>
          {scope === "mine" ? "目前沒有指派給你的任務。" : "目前沒有任務。可在任一發現事項頁面建立改善任務。"}
        </Empty>
      )}
      {data && data.length > 0 && (
        <div className="table-wrap">
          <table className="readable" data-testid="tasks-table">
            <thead>
              <tr>
                <th className="nowrap">優先</th>
                <th>發現事項</th>
                <th className="nowrap">負責人</th>
                <th className="nowrap">期限</th>
                <th className="nowrap">狀態</th>
                <th className="nowrap">如何驗證</th>
              </tr>
            </thead>
            <tbody>
              {data.map((t) => (
                <tr key={t.id} data-testid="task-row">
                  <td className="prio">{t.priority}</td>
                  <td>
                    <Link href={`/findings/${t.finding.id}`}>{t.finding.title}</Link>
                    <span className="sub">
                      <SeverityBadge s={t.finding.severity} /> 步驟 {t.steps.filter((s) => s.done).length}/
                      {t.steps.length}
                    </span>
                  </td>
                  <td className="nowrap">{t.owner?.name ?? <span className="muted">未指派</span>}</td>
                  <td className="nowrap">
                    {t.due_date ?? "—"}
                    {t.overdue && (
                      <span className="badge st-open" style={{ marginLeft: 6 }}>
                        逾期
                      </span>
                    )}
                  </td>
                  <td className="nowrap">
                    <span className={TASK_STATUS_CLASS[t.status]}>{t.status_zh}</span>
                    {t.risk_expiring_soon && <span className="sub">接受風險即將到期（{t.risk_until}）</span>}
                    {t.self_attested && <span className="sub">自我確認，未經獨立驗證</span>}
                  </td>
                  <td className="nowrap">{t.verification_method === "rescan" ? "重新掃描" : "第二人確認"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
