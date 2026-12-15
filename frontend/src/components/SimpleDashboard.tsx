"use client";

import { Link } from "@/lib/router";
import { useState } from "react";
import { ApiError, post } from "@/lib/api";
import { ErrorBox, Loading, PageHeader, SeverityBadge, useApi } from "./ui";

interface Group {
  key: string;
  title: string;
  why: string;
  actions: string[];
  confirm: string;
  count: number;
  high_count: number;
  worst_severity: string;
  tasks: { none: number; in_progress: number; waiting_verification: number };
  examples: { id: string; title: string; severity: string }[];
  simulated: boolean;
}
interface Simple {
  active_total: number;
  high_total: number;
  groups: Group[];
  tasks: {
    verified: number;
    verified_by_scan: number;
    confirmed_by_person: number;
    waiting_verification: number;
    in_progress: number;
  };
}

/** Simple mode: what are the risks, why they matter, what to do, how to confirm — in plain Traditional Chinese. */
export default function SimpleDashboard() {
  const { data, error, loading, reload } = useApi<Simple>("/api/dashboard/simple");
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<Record<string, string>>({});
  async function createTasks(key: string) {
    setBusy(key);
    try {
      const r = await post<{ created: number }>(`/api/dashboard/simple/groups/${key}/tasks`);
      setMsg((m) => ({ ...m, [key]: `已建立 ${r.created} 個改善任務，請到「改善任務」指派負責人與期限。` }));
      reload();
    } catch (e) {
      setMsg((m) => ({ ...m, [key]: e instanceof ApiError ? e.message : "建立失敗，請稍後再試" }));
    } finally {
      setBusy(null);
    }
  }
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return null;
  return (
    <>
      <PageHeader title="資安總覽" desc="目前公司有哪些資安風險、為什麼重要、該怎麼做，以及怎麼確認已經改善。">
        <Link className="btn" href="/check/message">
          檢查可疑訊息
        </Link>
      </PageHeader>

      <section className="card summary-card" data-testid="simple-summary">
        {data.active_total === 0 ? (
          <p className="summary-line">目前沒有待處理的風險。這只代表系統沒有偵測到，不代表絕對安全。</p>
        ) : (
          <p className="summary-line">
            目前有 <strong>{data.active_total}</strong> 項待處理的風險，分成 <strong>{data.groups.length}</strong> 類
            {data.high_total > 0 && (
              <>
                ，其中 <strong className="text-high">{data.high_total}</strong> 項需要優先處理
              </>
            )}
            。
          </p>
        )}
        <div className="summary-chips">
          <span className="badge neutral">改善中 {data.tasks.in_progress}</span>
          <span className="badge warn">等待驗證 {data.tasks.waiting_verification}</span>
          <span className="badge ok">掃描驗證 {data.tasks.verified_by_scan}</span>
          <span className="badge neutral">人工確認（未經掃描驗證） {data.tasks.confirmed_by_person}</span>
          <Link href="/tasks" className="hint">
            查看改善任務 →
          </Link>
        </div>
      </section>

      {data.groups.map((g, i) => (
        <section key={g.key} className="card risk-group" data-testid="risk-group">
          <div className="section-head">
            <span className="rank-no">{i + 1}</span>
            <h2>{g.title}</h2>
            <SeverityBadge s={g.worst_severity} />
            <span className="badge neutral">{g.count} 項</span>
            {g.simulated && <span className="badge origin-sim">示範／合成資料</span>}
          </div>
          <div className="qa">
            <div>
              <h3>為什麼重要</h3>
              <p>{g.why}</p>
            </div>
            <div>
              <h3>該怎麼做</h3>
              <ol>
                {g.actions.map((a) => (
                  <li key={a}>{a}</li>
                ))}
              </ol>
            </div>
            <div>
              <h3>怎麼確認改善成功</h3>
              <p>{g.confirm}</p>
            </div>
          </div>
          <div className="group-foot">
            <span className="hint">
              {g.tasks.none > 0 ? `${g.tasks.none} 項還沒有改善任務` : "每一項都已建立改善任務"}
              {g.tasks.in_progress > 0 && `｜改善中 ${g.tasks.in_progress}`}
              {g.tasks.waiting_verification > 0 && `｜等待驗證 ${g.tasks.waiting_verification}`}
            </span>
            {g.tasks.none > 0 && (
              <button
                type="button"
                className="btn small ghost"
                disabled={busy === g.key}
                onClick={() => createTasks(g.key)}
                data-testid="group-create-tasks"
              >
                {busy === g.key ? "建立中…" : `為這 ${g.tasks.none} 項建立改善任務`}
              </button>
            )}
            {msg[g.key] && (
              <span className="hint" role="status">
                {msg[g.key]}
              </span>
            )}
            <span className="examples">
              例如：
              {g.examples.map((e, j) => (
                <span key={e.id}>
                  {j > 0 && "、"}
                  <Link href={`/findings/${e.id}`}>{e.title}</Link>
                </span>
              ))}
            </span>
          </div>
        </section>
      ))}
      <p className="hint">想看規則代碼、證據與排序理由，請切換到右上角的「專業」模式。</p>
    </>
  );
}
