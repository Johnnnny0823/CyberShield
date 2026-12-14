"use client";

import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { Empty, ErrorBox, Loading, OriginBadge, PageHeader, useApi } from "@/components/ui";
import { del, post } from "@/lib/api";
import { ASSET_TYPE_ZH, EXPOSURE_ZH } from "@/lib/labels";
import type { Asset } from "@/lib/types";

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

  function authorize(a: Asset) {
    const scope = prompt(`請說明「${a.name}」的授權範圍（例如：本公司自有程式碼，僅本地靜態掃描）`);
    if (!scope) return;
    if (!confirm("確認此資產為本企業所有，或已取得明確書面授權？此確認將寫入稽核紀錄。")) return;
    void run(() => post(`/api/assets/${a.id}/authorize`, { scope, attest: true }));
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
                      <span className="badge origin-real" title={a.authorization_scope}>
                        已授權
                      </span>
                    ) : (
                      <span className="badge neutral">未授權</span>
                    )}
                  </td>
                  <td>
                    <OriginBadge o={a.data_origin} />
                  </td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {canWrite(me, "admin") && !a.authorized && (
                      <button className="btn small ghost" disabled={busy} onClick={() => authorize(a)}>
                        記錄授權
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
