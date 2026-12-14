"use client";

import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import DeviceTokens from "@/components/DeviceTokens";
import { ErrorBox, Loading, PageHeader, TableScroll, useApi } from "@/components/ui";
import { api, patch } from "@/lib/api";
import type { ToolStatus } from "@/lib/types";

interface SettingsResp {
  tenant: { name: string; federation_opt_in: boolean; llm_opt_in: boolean; data_origin: string };
  integrations: Record<string, { status?: string; note: string; adapter?: string; version?: string }>;
  scanners: ToolStatus[];
  limits: Record<string, number>;
  outbound_network: string;
}

const INTEG_ZH: Record<string, string> = {
  llm: "外部 AI 模型",
  threat_intel: "測試情資（fixture）",
  real_intel: "臺灣 165 涉詐網域情資",
  email: "電子郵件整合",
  line: "LINE",
};

export default function Settings() {
  const me = useMe();
  const { data, error, loading, reload } = useApi<SettingsResp>("/api/settings");
  const [days, setDays] = useState(180);
  const [msg, setMsg] = useState<string | null>(null);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return null;
  const owner = canWrite(me, "owner");
  return (
    <>
      <PageHeader title="設定" desc="整合狀態、資料政策與產品限制。" />
      {msg && <div className="notice">{msg}</div>}
      <section className="card">
        <h2>外部整合狀態</h2>
        <TableScroll label="外部整合狀態">
          <table>
            <tbody>
              {Object.entries(data.integrations).map(([k, v]) => (
                <tr key={k}>
                  <td>{INTEG_ZH[k] ?? k}</td>
                  <td>{v.status ?? `${v.adapter} ${v.version}`}</td>
                  <td className="muted">{v.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
        <p className="hint">{data.outbound_network}</p>
      </section>
      <section className="card">
        <h2>企業偏好</h2>
        <label style={{ fontWeight: 400 }}>
          <input
            type="checkbox"
            checked={data.tenant.federation_opt_in}
            disabled={!owner}
            onChange={async (e) => {
              await patch("/api/settings", { federation_opt_in: e.target.checked });
              await reload();
            }}
          />{" "}
          參與隱私保護聯防研究原型（僅送出威脅類別計數的秘密份額，不送原始資料）
        </label>
        <label style={{ fontWeight: 400 }}>
          <input type="checkbox" checked={data.tenant.llm_opt_in} disabled />
          允許將遮蔽後的結構化證據送往外部 AI 模型（此版本未整合，無法啟用）
        </label>
      </section>
      {canWrite(me, "admin") && <DeviceTokens />}
      <section className="card">
        <h2>資料保留與刪除</h2>
        <p className="muted">
          系統不保存受檢原始內容（訊息、程式碼、設定），只保存雜湊與遮蔽後摘錄；上傳的掃描原始碼在掃描完成後即刪除。稽核紀錄不會被刪除。
        </p>
        {owner && (
          <div className="row">
            <div>
              <label htmlFor="days">刪除幾天前的分析結果（含發現與證據）</label>
              <input
                id="days"
                type="number"
                min={1}
                max={3650}
                value={days}
                onChange={(e) => setDays(Number(e.target.value))}
              />
            </div>
            <div style={{ flex: "0 0 auto" }}>
              <button
                className="btn danger"
                onClick={async () => {
                  if (!confirm(`永久刪除 ${days} 天前的分析結果？此動作無法復原（稽核紀錄保留）。`)) return;
                  const r = await api<{ analyses_deleted: number }>(`/api/settings/retention/purge?days=${days}`, {
                    method: "POST",
                  });
                  setMsg(`已刪除 ${r.analyses_deleted} 筆分析`);
                }}
              >
                執行刪除
              </button>
            </div>
          </div>
        )}
      </section>
      <section className="card">
        <h2>產品限制（請務必閱讀）</h2>
        <ul>
          <li>本系統為降低日常資安維運負擔的輔助工具，不保證安全，亦不取代資安專家或 24 小時監控（SOC/MDR）。</li>
          <li>所有分析為靜態分析；未偵測到風險不代表安全。</li>
          <li>AI 說明僅依結構化證據產生，不會自動封鎖、修改程式、寄信或外送資料；所有處置需人工核准。</li>
          <li>
            真實情資目前只有臺灣 165
            涉詐網域（每月更新，需管理者匯入）；其餘情資仍為本地測試資料（fixture）。情資沒有命中不代表安全。
          </li>
          <li>企業聯防為研究原型：節點在同一主機模擬，總計數仍可能洩漏資訊，不具差分隱私。</li>
        </ul>
        <h3>上傳限制</h3>
        <p className="mono">{JSON.stringify(data.limits)}</p>
      </section>
    </>
  );
}
