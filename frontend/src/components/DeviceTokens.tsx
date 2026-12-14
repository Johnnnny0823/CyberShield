"use client";

import { useState } from "react";
import { del, post } from "@/lib/api";
import { fmtTime } from "@/lib/labels";
import { ErrorBox, TableScroll, useApi } from "./ui";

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
  const [pair, setPair] = useState<{ code: string; expires_at: string } | null>(null);
  const [pairName, setPairName] = useState("");

  return (
    <section className="card" data-testid="device-tokens">
      <h2>瀏覽器裝置權杖</h2>
      <p className="muted">
        給 CyberShield
        瀏覽器擴充功能使用。權杖只能「回報事件」，不能讀取任何資料；回報的事件一律列為待人工確認。權杖只顯示一次，系統只保存雜湊。
      </p>
      {error && <ErrorBox message={error} />}
      {err && <ErrorBox message={err} />}
      <h3 style={{ marginTop: 14 }}>用綁定碼連接擴充功能（建議）</h3>
      <form
        className="row"
        onSubmit={async (e) => {
          e.preventDefault();
          setErr(null);
          try {
            setPair(
              await post<{ code: string; expires_at: string }>("/api/device-tokens/pairing-code", {
                name: pairName,
                days,
              }),
            );
            setPairName("");
          } catch (x) {
            setErr((x as Error).message);
          }
        }}
      >
        <div style={{ flex: 2 }}>
          <label htmlFor="pair-name">這台電腦的名稱</label>
          <input
            id="pair-name"
            type="text"
            value={pairName}
            onChange={(e) => setPairName(e.target.value)}
            required
            maxLength={200}
            placeholder="例：小美的筆電"
          />
        </div>
        <div style={{ flex: "0 0 auto" }}>
          <button className="btn" type="submit">
            產生綁定碼
          </button>
        </div>
      </form>
      {pair && (
        <div className="callout warn" data-testid="pairing-code">
          <p>在那台電腦的 CyberShield 擴充功能「設定」頁，於「綁定碼」欄輸入：</p>
          <p className="pair-code">{pair.code}</p>
          <p className="hint">
            10 分鐘內有效、只能使用一次（到 {fmtTime(pair.expires_at)}）。連線後就會出現在下方清單。
          </p>
          <button
            type="button"
            className="btn ghost small"
            onClick={() => {
              setPair(null);
              void reload();
            }}
          >
            完成
          </button>
        </div>
      )}
      <details className="subtle-section">
        <summary>進階：直接建立權杖（需要手動複製長字串）</summary>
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
            <input
              id="dt-name"
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              maxLength={200}
            />
          </div>
          <div>
            <label htmlFor="dt-days">有效天數</label>
            <input
              id="dt-days"
              type="number"
              min={1}
              max={365}
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
            />
          </div>
          <div style={{ flex: "0 0 auto" }}>
            <button className="btn" type="submit">
              建立權杖
            </button>
          </div>
        </form>
      </details>
      {created && (
        <div className="notice" data-testid="new-token">
          請立即複製到擴充功能設定，此權杖不會再次顯示：
          <pre>{created}</pre>
        </div>
      )}
      {data && data.length === 0 ? (
        <p className="muted" style={{ marginTop: 12 }}>
          目前沒有已連線的裝置。安裝瀏覽器擴充功能後，按上方「產生綁定碼」，在擴充功能設定頁輸入即可。
        </p>
      ) : (
        <TableScroll label="已連線的裝置">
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
        </TableScroll>
      )}
    </section>
  );
}
