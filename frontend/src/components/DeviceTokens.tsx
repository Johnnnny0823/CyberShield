"use client";

import { useState } from "react";
import { del, post } from "@/lib/api";
import { fmtTime } from "@/lib/labels";
import { ErrorBox, useApi } from "./ui";

interface Token {
  id: string;
  name: string;
  scopes: string[];
  created_at: string;
  expires_at: string;
  revoked: boolean;
  last_used_at: string | null;
}

/** Admin-only: write-only device tokens for the CyberShield browser extension (ADR-025). */
export default function DeviceTokens() {
  const { data, error, reload } = useApi<Token[]>("/api/device-tokens");
  const [name, setName] = useState("");
  const [days, setDays] = useState(90);
  const [created, setCreated] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  return (
    <section className="card" data-testid="device-tokens">
      <h2>瀏覽器裝置權杖</h2>
      <p className="muted">
        給 CyberShield 瀏覽器擴充功能使用。權杖只能「回報事件」，不能讀取任何資料；回報的事件一律列為待人工確認。權杖只顯示一次，系統只保存雜湊。
      </p>
      {error && <ErrorBox message={error} />}
      {err && <ErrorBox message={err} />}
      <form
        className="row"
        onSubmit={async (e) => {
          e.preventDefault();
          setErr(null);
          try {
            const r = await post<{ token: string }>("/api/device-tokens", { name, days });
            setCreated(r.token);
            setName("");
            await reload();
          } catch (x) {
            setErr((x as Error).message);
          }
        }}
      >
        <div style={{ flex: 2 }}>
          <label htmlFor="dt-name">裝置名稱</label>
          <input id="dt-name" type="text" value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} />
        </div>
        <div>
          <label htmlFor="dt-days">有效天數</label>
          <input id="dt-days" type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} />
        </div>
        <div style={{ flex: "0 0 auto" }}>
          <button className="btn" type="submit">
            建立權杖
          </button>
        </div>
      </form>
      {created && (
        <div className="notice" data-testid="new-token">
          請立即複製到擴充功能設定，此權杖不會再次顯示：
          <pre>{created}</pre>
        </div>
      )}
      {data && data.length === 0 ? (
        <p className="muted" style={{ marginTop: 12 }}>目前沒有裝置權杖。安裝瀏覽器擴充功能後，在這裡建立一個權杖並貼到擴充功能的設定頁。</p>
      ) : (
      <table style={{ marginTop: 12 }}>
        <thead>
          <tr>
            <th>名稱</th>
            <th>到期</th>
            <th>最後使用</th>
            <th>狀態</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          {(data ?? []).map((t) => (
            <tr key={t.id}>
              <td>{t.name}</td>
              <td>{fmtTime(t.expires_at)}</td>
              <td>{t.last_used_at ? fmtTime(t.last_used_at) : "—"}</td>
              <td>{t.revoked ? "已撤銷" : "有效"}</td>
              <td>
                {!t.revoked && (
                  <button
                    className="btn small ghost danger-text"
                    onClick={async () => {
                      if (!confirm(`撤銷權杖「${t.name}」？擴充功能將無法再回報。`)) return;
                      await del(`/api/device-tokens/${t.id}`);
                      await reload();
                    }}
                  >
                    撤銷
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      )}
    </section>
  );
}
