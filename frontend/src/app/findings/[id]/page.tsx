"use client";

import { Link } from "@/lib/router";
import { useParams } from "@/lib/router";
import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import FindingPlaybook from "@/components/Playbook";
import RemediationCard from "@/components/RemediationCard";
import {
  ConfidenceBadge,
  ErrorBox,
  Loading,
  OriginBadge,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  useApi,
} from "@/components/ui";
import { patch, post } from "@/lib/api";
import { EXPOSURE_ZH, MODULE_ZH, ORIGIN_ZH, OUTCOME_ZH, STATUS_ZH, fmtTime } from "@/lib/labels";
import type { FindingDetail } from "@/lib/types";

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const me = useMe();
  const { data: f, error, loading, reload } = useApi<FindingDetail>(`/api/findings/${id}`);
  const [rec, setRec] = useState("");
  const [outcome, setOutcome] = useState("approved");
  const [rationale, setRationale] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setActionError(null);
    try {
      await fn();
      await reload();
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (loading && !f) return <Loading />;
  if (error)
    return (
      <>
        <PageHeader title="無法開啟這筆發現事項" desc="資料可能不存在、已被刪除，或不屬於你目前所在的企業。" />
        <ErrorBox message={error} onRetry={reload} />
      </>
    );
  if (!f) return null;
  const evById = Object.fromEntries(f.evidence.map((e, i) => [e.id, i + 1]));
  return (
    <>
      <PageHeader title={f.title} desc={`${MODULE_ZH[f.source_module] ?? f.source_module} · 規則 ${f.rule_id}`}>
        <SeverityBadge s={f.severity} /> <ConfidenceBadge c={f.confidence} /> <StatusBadge s={f.status} />{" "}
        <OriginBadge o={f.data_origin} />
      </PageHeader>
      {actionError && <ErrorBox message={actionError} />}
      <div className="grid cols-2">
        <section className="card">
          <h2>說明與建議</h2>
          <p>{f.description}</p>
          <p>
            <strong>建議：</strong>
            {f.recommendation}
          </p>
          <dl className="kv">
            <dt>關聯資產</dt>
            <dd>
              {f.asset
                ? `${f.asset.name}（重要性 ${f.asset.criticality}、${EXPOSURE_ZH[f.asset.exposure]}）`
                : "未關聯（影響範圍待確認）"}
            </dd>
            <dt>分類</dt>
            <dd>{f.category === "quality" ? "程式碼品質" : "資安"}</dd>
            {f.analysis_id && (
              <>
                <dt>來源分析</dt>
                <dd>
                  <Link href={`/analyses/${f.analysis_id}`}>查看</Link>
                </dd>
              </>
            )}
          </dl>
        </section>
        <section className="card">
          <h2>優先排序理由（序位規則）</h2>
          <ul data-testid="rank-reasons">
            {f.rank_reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
          <p className="hint">排序依可檢驗的規則計算（docs/DECISIONS.md ADR-011），不代表攻擊發生機率。</p>
        </section>
      </div>
      <RemediationCard findingId={f.id} onChange={() => void reload()} />
      <section className="card">
        <h2>證據（{f.evidence.length}）</h2>
        {f.evidence.map((e, i) => (
          <div className="evidence" key={e.id} data-testid="evidence">
            <div className="row" style={{ alignItems: "center" }}>
              <strong style={{ flex: "0 0 auto" }}>#{i + 1}</strong>
              <span style={{ flex: "0 0 auto" }} className={`badge obs-${e.observation}`}>
                {e.observation_zh}
              </span>
              <span style={{ flex: 1 }} className="mono">
                {e.location}
              </span>
              {e.data_origin !== "authorized_real" && (
                <span className="badge origin-sim" style={{ flex: "0 0 auto" }}>
                  {ORIGIN_ZH[e.data_origin]}
                </span>
              )}
            </div>
            <pre>{e.excerpt}</pre>
            {e.detail && <div className="hint">{e.detail}</div>}
            <div className="hint">
              {e.tool} {e.tool_version} · 規則 {e.rule_id} · {fmtTime(e.collected_at)} · 內容 SHA-256{" "}
              <span className="mono">{e.content_sha256.slice(0, 16)}…</span>
            </div>
          </div>
        ))}
      </section>
      <section className="card">
        <div className="row" style={{ alignItems: "center" }}>
          <h2 style={{ margin: 0 }}>AI 輔助說明</h2>
          <div style={{ flex: "0 0 auto" }}>
            <button
              className="btn small"
              disabled={busy || !canWrite(me)}
              onClick={() => void run(() => post(`/api/findings/${f.id}/explain`))}
            >
              產生說明
            </button>
          </div>
        </div>
        {f.explanation ? (
          <div data-testid="explanation">
            <p className="hint">
              產生方式：
              {f.explanation.provider === "template"
                ? "確定性範本（未使用外部 AI 模型）"
                : f.explanation.provider} ·{" "}
              {f.explanation.model} · {fmtTime(f.explanation.created_at)}
            </p>
            <p>{f.explanation.content.summary}</p>
            <p>{f.explanation.content.why_it_matters}</p>
            <p>引用證據：{f.explanation.content.evidence_refs.map((r) => `#${evById[r] ?? "?"}`).join("、")}</p>
            {f.explanation.content.questions_to_confirm.length > 0 && (
              <>
                <strong>待確認問題</strong>
                <ul>
                  {f.explanation.content.questions_to_confirm.map((q) => (
                    <li key={q}>{q}</li>
                  ))}
                </ul>
              </>
            )}
            <ul className="hint">
              {f.explanation.content.limitations.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="muted">尚未產生。說明只依結構化證據生成，不會執行任何處置。</p>
        )}
      </section>
      <section className="card">
        <h2>應變建議（引用已查證來源）</h2>
        <FindingPlaybook findingId={f.id} />
      </section>
      <section className="card">
        <h2>人工審核與決策</h2>
        {canWrite(me) && (
          <>
            <div className="row">
              <div>
                <label htmlFor="status">變更狀態</label>
                <select
                  id="status"
                  value={f.status}
                  disabled={busy}
                  onChange={(e) => void run(() => patch(`/api/findings/${f.id}/status`, { status: e.target.value }))}
                >
                  {Object.entries(STATUS_ZH)
                    .filter(([k]) => k !== "remediated" || f.status === "remediated")
                    .map(([k, v]) => (
                      <option key={k} value={k} disabled={k === "remediated"}>
                        {v}
                      </option>
                    ))}
                </select>
                <p className="hint">「已修補」不能手動選擇：請用上方的改善任務，修正後重新掃描或由第二人確認。</p>
              </div>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void run(async () => {
                  await post(`/api/findings/${f.id}/decisions`, {
                    recommendation: rec || f.recommendation,
                    outcome,
                    rationale,
                  });
                  setRec("");
                  setRationale("");
                });
              }}
            >
              <label htmlFor="rec">處置建議</label>
              <input
                id="rec"
                type="text"
                value={rec}
                onChange={(e) => setRec(e.target.value)}
                placeholder={f.recommendation}
              />
              <div className="row">
                <div>
                  <label htmlFor="outcome">決策</label>
                  <select id="outcome" value={outcome} onChange={(e) => setOutcome(e.target.value)}>
                    <option value="approved">核准</option>
                    <option value="rejected">拒絕</option>
                    <option value="pending">待確認</option>
                  </select>
                </div>
                <div style={{ flex: 3 }}>
                  <label htmlFor="rationale">理由</label>
                  <input id="rationale" type="text" value={rationale} onChange={(e) => setRationale(e.target.value)} />
                </div>
              </div>
              <button className="btn" type="submit" disabled={busy} style={{ marginTop: 10 }}>
                記錄決策
              </button>
            </form>
          </>
        )}
        <table style={{ marginTop: 14 }}>
          <tbody>
            {f.decisions.map((d) => (
              <tr key={d.id} data-testid="decision-row">
                <td>{fmtTime(d.created_at)}</td>
                <td>{OUTCOME_ZH[d.outcome]}</td>
                <td>{d.recommendation}</td>
                <td>{d.rationale}</td>
                <td>{d.decided_by}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {f.decisions.length === 0 && <p className="muted">尚無決策紀錄。</p>}
      </section>
    </>
  );
}
