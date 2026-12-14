"use client";

import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { Empty, ErrorBox, Loading, OriginBadge, PageHeader, useApi } from "@/components/ui";
import { del, post } from "@/lib/api";
import { ASSET_TYPE_ZH, EXPOSURE_ZH } from "@/lib/labels";
import type { Asset } from "@/lib/types";

const NETWORK_TYPES = ["server", "domain", "web_app", "other"];

function AuthorizePanel({
  asset,
  busy,
  onCancel,
  onSubmit,
}: {
  asset: Asset;
  busy: boolean;
  onCancel: () => void;
  onSubmit: (scope: string) => void;
}) {
  const [scope, setScope] = useState(asset.authorized ? asset.authorization_scope : "");
  const [attest, setAttest] = useState(false);
  const [preview, setPreview] = useState<{ text: string; targets: string; empty: boolean } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const network = NETWORK_TYPES.includes(asset.type);
  const checked = preview !== null && preview.text === scope;
  async function check() {
    setErr(null);
    try {
      const r = await post<{ targets: string; empty: boolean }>("/api/assets/scope-preview", { scope });
      setPreview({ text: scope, ...r });
    } catch (e) {
      setErr((e as Error).message);
    }
  }
  return (
    <form
      className="card"
      aria-labelledby="auth-title"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit(scope);
      }}
    >
      <h2 id="auth-title">
        {asset.authorized ? "更新授權範圍" : "記錄授權"}：{asset.name}
      </h2>
      <label htmlFor="auth-scope">授權範圍說明（至少 5 個字）</label>
      <textarea
        id="auth-scope"
        rows={3}
        value={scope}
        maxLength={2000}
        autoFocus
        onChange={(e) => setScope(e.target.value)}
        aria-describedby="auth-scope-hint"
      />
      <p className="hint" id="auth-scope-hint">
        {network
          ? "外部曝險報告只會匯入這裡寫明的 IP、網段或主機名稱。例如：公司對外 IP 203.0.113.0/28、erp.example.com（依 2026-12 弱點檢測授權書）。"
          : "例如：本公司自有程式碼 repo，僅本地靜態掃描。若之後要匯入外部曝險報告，需寫明 IP、網段或主機名稱。"}
      </p>
      <div className="btn-row">
        <button
          type="button"
          className="btn small ghost"
          disabled={scope.trim().length < 5}
          onClick={() => void check()}
        >
          檢視系統辨識結果
        </button>
      </div>
      {err && <ErrorBox message={err} />}
      {checked && (
        <div className="notice" role="status">
          {preview.empty
            ? `沒有辨識到 IP、網段或主機名稱。這份授權可用於本地程式碼掃描，但${network ? "無法" : "不能用來"}匯入外部曝險報告。`
            : `系統辨識到的匯入範圍：${preview.targets}。報告中不在此範圍的主機會被略過，且不保存其位址。`}
        </div>
      )}
      <label className="check-line">
        <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} />
        我確認此資產為本企業所有，或已取得明確書面授權。授權內容與確認人會寫入稽核紀錄。
      </label>
      <p className="hint">
        授權後系統仍不會主動掃描；只允許對此資產執行本地程式碼掃描或匯入範圍內的既有報告。範圍有誤時，管理者可再次更新，舊範圍會保留在稽核紀錄。
      </p>
      <div className="btn-row">
        <button className="btn" type="submit" disabled={busy || !attest || !checked || scope.trim().length < 5}>
          確認授權
        </button>
        <button type="button" className="btn ghost" onClick={onCancel}>
          取消
        </button>
      </div>
      {!checked && scope.trim().length >= 5 && <p className="hint">確認前請先按「檢視系統辨識結果」。</p>}
    </form>
  );
}

const EMPTY = {
  type: "web_app",
  name: "",
  description: "",
  criticality: 2,
  exposure: "unknown",
  owner: "",
  workspace_path: "",
};

export default function Assets() {
  const me = useMe();
  const { data, error, loading, reload } = useApi<Asset[]>("/api/assets");
  const [form, setForm] = useState(EMPTY);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [authFor, setAuthFor] = useState<Asset | null>(null);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
      await reload();
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function authorize(a: Asset, scope: string) {
    void run(async () => {
      await post(`/api/assets/${a.id}/authorize`, { scope, attest: true });
      setAuthFor(null);
    });
  }

  return (
    <>
      <PageHeader title="企業資產" desc="登錄資訊資產與重要性。程式碼掃描只允許對已記錄授權的資產執行。" />
      {canWrite(me) && (
        <form
          className="card"
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              await post("/api/assets", { ...form, criticality: Number(form.criticality) });
              setForm(EMPTY);
            });
          }}
        >
          <h2>新增資產</h2>
          <div className="row">
            <div>
              <label htmlFor="a-name">名稱</label>
              <input
                id="a-name"
                type="text"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                required
              />
            </div>
            <div>
              <label htmlFor="a-type">類型</label>
              <select id="a-type" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>
                {Object.entries(ASSET_TYPE_ZH).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="a-crit">重要性（1–4）</label>
              <select
                id="a-crit"
                value={form.criticality}
                onChange={(e) => setForm({ ...form, criticality: Number(e.target.value) })}
              >
                <option value={1}>1 低</option>
                <option value={2}>2 中</option>
                <option value={3}>3 高</option>
                <option value={4}>4 關鍵業務</option>
              </select>
            </div>
            <div>
              <label htmlFor="a-exp">暴露程度</label>
              <select id="a-exp" value={form.exposure} onChange={(e) => setForm({ ...form, exposure: e.target.value })}>
                <option value="internet">對外（網際網路可達）</option>
                <option value="internal">僅內部</option>
                <option value="unknown">未知</option>
              </select>
            </div>
          </div>
          <div className="row">
            <div>
              <label htmlFor="a-owner">負責人</label>
              <input
                id="a-owner"
                type="text"
                value={form.owner}
                onChange={(e) => setForm({ ...form, owner: e.target.value })}
              />
            </div>
            <div style={{ flex: 2 }}>
              <label htmlFor="a-path">本機工作區路徑（選填，僅限伺服器允許的根目錄）</label>
              <input
                id="a-path"
                type="text"
                value={form.workspace_path}
                onChange={(e) => setForm({ ...form, workspace_path: e.target.value })}
              />
            </div>
          </div>
          <button className="btn" type="submit" disabled={busy} style={{ marginTop: 12 }}>
            新增
          </button>
        </form>
      )}
      {msg && <ErrorBox message={msg} />}
      {authFor && (
        <AuthorizePanel
          key={authFor.id}
          asset={authFor}
          busy={busy}
          onCancel={() => setAuthFor(null)}
          onSubmit={(scope) => authorize(authFor, scope)}
        />
      )}
      {loading && !data && <Loading />}
      {error && <ErrorBox message={error} onRetry={reload} />}
      {data && data.length === 0 && <Empty>尚未登錄資產。先新增資產，風險排序才能考量資產重要性與暴露程度。</Empty>}
      {data && data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>名稱</th>
                <th>類型</th>
                <th className="num">重要性</th>
                <th>暴露</th>
                <th>掃描授權</th>
                <th>資料來源</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id} data-testid="asset-row">
                  <td>
                    {a.name}
                    {a.workspace_path && <div className="hint mono">{a.workspace_path}</div>}
                  </td>
                  <td>{ASSET_TYPE_ZH[a.type]}</td>
                  <td className="num">{a.criticality}</td>
                  <td>{EXPOSURE_ZH[a.exposure]}</td>
                  <td>
                    {a.authorized ? (
                      <>
                        <span className="badge origin-real">已授權</span>
                        <div className="hint wrap-anywhere">
                          {a.authorization_targets
                            ? `可匯入：${a.authorization_targets}`
                            : "未辨識到 IP／主機（僅適用程式碼掃描）"}
                        </div>
                      </>
                    ) : (
                      <span className="badge neutral">未授權</span>
                    )}
                  </td>
                  <td>
                    <OriginBadge o={a.data_origin} />
                  </td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {canWrite(me, "admin") && (
                      <button className="btn small ghost" disabled={busy} onClick={() => setAuthFor(a)}>
                        {a.authorized ? "更新授權範圍" : "記錄授權"}
                      </button>
                    )}{" "}
                    {canWrite(me, "admin") && (
                      <button
                        className="btn small ghost danger-text"
                        disabled={busy}
                        onClick={() =>
                          confirm(`刪除資產「${a.name}」？刪除後無法復原。`) &&
                          void run(() => del(`/api/assets/${a.id}`))
                        }
                      >
                        刪除
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
