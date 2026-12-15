"use client";

import { Link } from "@/lib/router";
import { useState } from "react";
import { canWrite, useMe } from "./AppShell";
import { ErrorBox, Loading, useApi } from "./ui";
import { patch, post } from "@/lib/api";
import { fmtTime } from "@/lib/labels";

export interface Task {
  id: string;
  finding: { id: string; title: string; rule_id: string; severity: string; source_module: string; status: string };
  owner: { id: string; name: string | null } | null;
  external_owner: string | null;
  external_contact: string | null;
  priority: string;
  due_date: string | null;
  overdue: boolean;
  steps: { text: string; done: boolean }[];
  status: string;
  status_zh: string;
  verification_method: "rescan" | "second_person";
  verification_hint: string;
  fix_note: string | null;
  submitted_by: string | null;
  submitted_at: string | null;
  verified_at: string | null;
  verified_by: string | null;
  verification_analysis_id: string | null;
  verification_note: string | null;
  risk_reason: string | null;
  risk_until: string | null;
  risk_expiring_soon: boolean;
  self_attested: boolean;
  verification_basis: "scan_observation" | "second_person" | "self_attested" | null;
  verification_basis_zh: string | null;
}

export const TASK_STATUS_CLASS: Record<string, string> = {
  todo: "badge neutral",
  in_progress: "badge warn",
  fix_submitted: "badge warn",
  verified: "badge ok",
  verification_failed: "badge st-open",
  risk_accepted: "badge neutral",
  false_positive: "badge neutral",
};

const OPEN = new Set(["todo", "in_progress", "verification_failed"]);

export function useAssignable() {
  return useApi<{ id: string; name: string; role: string }[]>("/api/users/assignable");
}

/** The improvement task of one finding: assign, follow steps, submit the fix, and get it VERIFIED (ADR-037). */
export default function RemediationCard({ findingId, onChange }: { findingId: string; onChange?: () => void }) {
  const me = useMe();
  const { data: task, loading, error, reload, setData } = useApi<Task | null>(`/api/findings/${findingId}/task`);
  const people = useAssignable();
  const [owner, setOwner] = useState("");
  const [due, setDue] = useState("");
  const [note, setNote] = useState("");
  const [panel, setPanel] = useState<"none" | "submit" | "confirm" | "risk" | "fp">("none");
  const [until, setUntil] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const write = canWrite(me);
  const admin = canWrite(me, "admin");

  async function act(fn: () => Promise<Task | null | unknown>) {
    setErr(null);
    setBusy(true);
    try {
      const r = await fn();
      if (r && typeof r === "object" && "status_zh" in (r as object)) setData(r as Task);
      else await reload();
      setPanel("none");
      setNote("");
      onChange?.();
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (loading && task === null && !error) return <Loading label="載入改善任務…" />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;

  const errBox = err && (
    <p role="alert" className="form-error">
      {err}
    </p>
  );

  if (!task) {
    return (
      <section className="card" data-testid="remediation">
        <h2>改善任務</h2>
        <p className="muted">把這個發現事項變成有負責人、步驟與期限的任務。完成後需要經過驗證，不能只靠打勾。</p>
        {write ? (
          <form
            className="row"
            onSubmit={(e) => {
              e.preventDefault();
              void act(() =>
                post(`/api/findings/${findingId}/task`, { owner_user_id: owner || null, due_date: due || null }),
              );
            }}
          >
            <div>
              <label htmlFor="task-owner">負責人</label>
              <select id="task-owner" value={owner} onChange={(e) => setOwner(e.target.value)}>
                <option value="">（稍後指派）</option>
                {people.data?.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div style={{ maxWidth: 200 }}>
              <label htmlFor="task-due">期限（選填）</label>
              <input id="task-due" type="date" value={due} onChange={(e) => setDue(e.target.value)} />
            </div>
            <div style={{ flex: "0 0 auto" }}>
              <button className="btn" type="submit" disabled={busy}>
                建立改善任務
              </button>
            </div>
          </form>
        ) : (
          <p className="hint">檢視者無法建立任務。</p>
        )}
        {errBox}
      </section>
    );
  }

  const t = task;
  const doneCount = t.steps.filter((s) => s.done).length;
  return (
    <section className="card" data-testid="remediation">
      <div className="section-head">
        <h2>改善任務</h2>
        <span className={TASK_STATUS_CLASS[t.status]} data-testid="task-status">
          {t.status_zh}
        </span>
        <span className="badge neutral">優先 {t.priority}</span>
        {t.overdue && <span className="badge st-open">已逾期</span>}
        {t.risk_expiring_soon && <span className="badge warn">接受風險即將到期</span>}
        {t.self_attested && <span className="badge warn">自我確認，未經獨立驗證</span>}
      </div>
      <p className="callout" style={{ marginTop: 10 }}>
        <strong>怎麼確認改善成功：</strong>
        {t.verification_hint}
      </p>

      <div className="row">
        <div>
          <label htmlFor="t-owner">負責人</label>
          <select
            id="t-owner"
            value={t.owner?.id ?? ""}
            disabled={!write || busy || !OPEN.has(t.status)}
            onChange={(e) =>
              void act(() =>
                patch(`/api/tasks/${t.id}`, e.target.value ? { owner_user_id: e.target.value } : { clear_owner: true }),
              )
            }
          >
            <option value="">（未指派）</option>
            {people.data?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
        <div style={{ maxWidth: 160 }}>
          <label htmlFor="t-prio">優先等級</label>
          <select
            id="t-prio"
            value={t.priority}
            disabled={!write || busy || !OPEN.has(t.status)}
            onChange={(e) => void act(() => patch(`/api/tasks/${t.id}`, { priority: e.target.value }))}
          >
            {["P1", "P2", "P3", "P4", "P5"].map((p) => (
              <option key={p}>{p}</option>
            ))}
          </select>
        </div>
        <div style={{ maxWidth: 200 }}>
          <label htmlFor="t-due">期限</label>
          <input
            id="t-due"
            type="date"
            value={t.due_date ?? ""}
            disabled={!write || busy || !OPEN.has(t.status)}
            onChange={(e) =>
              e.target.value && void act(() => patch(`/api/tasks/${t.id}`, { due_date: e.target.value }))
            }
          />
        </div>
      </div>
      <div className="row">
        <div>
          <label htmlFor="t-vendor">負責廠商（外包，選填）</label>
          <input
            id="t-vendor"
            key={`v-${t.external_owner ?? ""}`}
            defaultValue={t.external_owner ?? ""}
            maxLength={120}
            placeholder="例如：某某資訊有限公司"
            disabled={!write || busy || !OPEN.has(t.status)}
            onBlur={(e) =>
              e.target.value.trim() !== (t.external_owner ?? "") &&
              void act(() => patch(`/api/tasks/${t.id}`, { external_owner: e.target.value }))
            }
          />
        </div>
        <div>
          <label htmlFor="t-vendor-contact">廠商聯絡窗口</label>
          <input
            id="t-vendor-contact"
            key={`c-${t.external_contact ?? ""}`}
            defaultValue={t.external_contact ?? ""}
            maxLength={120}
            placeholder="公司信箱或客服電話（請勿填個人證號）"
            disabled={!write || busy || !OPEN.has(t.status)}
            onBlur={(e) =>
              e.target.value.trim() !== (t.external_contact ?? "") &&
              void act(() => patch(`/api/tasks/${t.id}`, { external_contact: e.target.value }))
            }
          />
        </div>
      </div>
      {t.external_owner && <p className="hint">此項由外部廠商處理；會列入「外部曝險改善」報告的「請廠商回覆」清單。</p>}

      <h3 style={{ marginTop: 16 }}>
        處置步驟（{doneCount}/{t.steps.length}）
      </h3>
      <ul className="steps-list" data-testid="task-steps">
        {t.steps.map((s, i) => (
          <li key={i}>
            <label className="check">
              <input
                type="checkbox"
                checked={s.done}
                disabled={!write || busy || !OPEN.has(t.status)}
                onChange={(e) => {
                  // optimistic: the box reacts immediately; the server copy is reloaded if saving fails
                  const steps = t.steps.map((x, j) => (j === i ? { ...x, done: e.target.checked } : x));
                  setData({ ...t, steps });
                  patch(`/api/tasks/${t.id}`, { steps }).catch((x) => {
                    setErr((x as Error).message);
                    void reload();
                  });
                }}
              />
              <span className={s.done ? "done" : ""}>{s.text}</span>
            </label>
          </li>
        ))}
      </ul>
      <p className="hint">勾選步驟只是幫你記錄進度，不代表問題已修好。</p>

      {t.fix_note && (
        <p>
          <strong>處置說明：</strong>
          {t.fix_note}
          <span className="hint">
            （{t.submitted_by}，{t.submitted_at && fmtTime(t.submitted_at)}）
          </span>
        </p>
      )}
      {t.verification_note && (
        <p className={t.status === "verification_failed" ? "form-error" : "form-ok"} data-testid="task-verification">
          {t.verification_basis_zh && (
            <>
              <strong>{t.verification_basis_zh}</strong>
              <br />
            </>
          )}
          {t.verification_note}
          {t.verified_by && `（${t.verified_by}${t.verified_at ? "，" + fmtTime(t.verified_at) : ""}）`}
          {t.verification_analysis_id && (
            <>
              {" "}
              <Link href={`/analyses/${t.verification_analysis_id}`}>查看驗證掃描</Link>
            </>
          )}
        </p>
      )}
      {t.risk_reason && (
        <p>
          <strong>接受風險理由：</strong>
          {t.risk_reason}（重新檢視日：{t.risk_until}）
        </p>
      )}

      {write && (
        <div className="btn-row">
          {t.status === "todo" && (
            <button
              className="btn ghost"
              disabled={busy}
              onClick={() => void act(() => patch(`/api/tasks/${t.id}`, { status: "in_progress" }))}
            >
              開始處理
            </button>
          )}
          {OPEN.has(t.status) && (
            <button className="btn" disabled={busy} onClick={() => setPanel("submit")}>
              {t.verification_method === "rescan" ? "我已修正，等待重新掃描驗證" : "提交處置說明"}
            </button>
          )}
          {admin && t.verification_method === "second_person" && t.status === "fix_submitted" && (
            <button className="btn" disabled={busy} onClick={() => setPanel("confirm")}>
              確認處置
            </button>
          )}
          {admin && !["verified", "risk_accepted", "false_positive"].includes(t.status) && (
            <>
              <button className="btn ghost" disabled={busy} onClick={() => setPanel("risk")}>
                接受風險
              </button>
              <button className="btn ghost" disabled={busy} onClick={() => setPanel("fp")}>
                標記為誤報
              </button>
            </>
          )}
          {admin && ["risk_accepted", "false_positive"].includes(t.status) && (
            <button
              className="btn ghost"
              disabled={busy}
              onClick={() => void act(() => post(`/api/tasks/${t.id}/reopen`))}
            >
              重新開啟
            </button>
          )}
        </div>
      )}

      {panel !== "none" && (
        <form
          className="form-narrow"
          style={{ marginTop: 12 }}
          onSubmit={(e) => {
            e.preventDefault();
            const url = { submit: "submit", confirm: "confirm", risk: "accept-risk", fp: "false-positive" }[panel];
            const body = panel === "risk" ? { reason: note, until } : panel === "fp" ? { reason: note } : { note };
            void act(() => post(`/api/tasks/${t.id}/${url}`, body));
          }}
        >
          <label htmlFor="t-note">
            {panel === "submit"
              ? "做了哪些處置？"
              : panel === "confirm"
                ? "你如何確認處置已完成？"
                : panel === "risk"
                  ? "為什麼接受這個風險？"
                  : "為什麼判斷是誤報？"}
          </label>
          <textarea
            id="t-note"
            style={{ minHeight: 80 }}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            required
            minLength={2}
          />
          {panel === "risk" && (
            <>
              <label htmlFor="t-until">重新檢視日期</label>
              <input id="t-until" type="date" value={until} onChange={(e) => setUntil(e.target.value)} required />
            </>
          )}
          {panel === "confirm" && (
            <p className="hint">
              確認者不能是處理人本人，會記錄為「人工確認，未經重新掃描驗證」。只有一位管理者的公司：提交後等 3
              天，可由自己確認並具體說明，會標示「自我確認，未經獨立驗證」。
            </p>
          )}
          <div className="btn-row">
            <button className="btn" type="submit" disabled={busy}>
              送出
            </button>
            <button type="button" className="btn ghost" onClick={() => setPanel("none")}>
              取消
            </button>
          </div>
        </form>
      )}
      {errBox}
    </section>
  );
}
