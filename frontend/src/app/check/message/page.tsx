"use client";

import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { AnalysisResult, AssetSelect, OriginSelect } from "@/components/findings";
import { ErrorBox, PageHeader } from "@/components/ui";
import { post } from "@/lib/api";
import type { Analysis } from "@/lib/types";

export default function MessageCheck() {
  const me = useMe();
  const [text, setText] = useState("");
  const [sender, setSender] = useState("");
  const [channel, setChannel] = useState("email");
  const [asset, setAsset] = useState("");
  const [origin, setOrigin] = useState("authorized_real");
  const [result, setResult] = useState<Analysis | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setResult(
        await post<Analysis>("/api/analyses/message", {
          text,
          sender,
          channel,
          asset_id: asset || null,
          data_origin: origin,
        }),
      );
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="訊息 / URL 檢查"
        desc="貼上可疑的電子郵件、簡訊或 LINE 轉傳內容。系統只做靜態分析：不會開啟連結、不展開短網址、不收集帳密。"
      />
      <form className="card" onSubmit={submit}>
        <label htmlFor="msg">訊息內容（可包含網址）</label>
        <textarea
          id="msg"
          value={text}
          onChange={(e) => setText(e.target.value)}
          required
          maxLength={100000}
          placeholder="例：您的帳號異常，請立即點擊 https://… 驗證密碼"
        />
        <div className="row">
          <div>
            <label htmlFor="channel">來源管道</label>
            <select id="channel" value={channel} onChange={(e) => setChannel(e.target.value)}>
              <option value="email">電子郵件</option>
              <option value="line">LINE（主動轉傳）</option>
              <option value="sms">簡訊</option>
              <option value="other">其他</option>
            </select>
          </div>
          <div>
            <label htmlFor="sender">寄件者（選填）</label>
            <input
              id="sender"
              type="text"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="name@example.com"
            />
          </div>
          <div>
            <label>關聯資產（選填）</label>
            <AssetSelect value={asset} onChange={setAsset} />
          </div>
          <div>
            <label>資料來源標記</label>
            <OriginSelect value={origin} onChange={setOrigin} />
          </div>
        </div>
        <p className="hint">請勿貼上真實的密碼或卡號；系統會遮蔽疑似秘密，但不保存原始內容，只保存雜湊與遮蔽後摘錄。</p>
        <button className="btn" type="submit" disabled={busy || !canWrite(me)} style={{ marginTop: 10 }}>
          {busy ? "分析中…" : "開始分析"}
        </button>
        {!canWrite(me) && <p className="hint">檢視者角色無法提交分析。</p>}
      </form>
      {error && <ErrorBox message={error} />}
      {result && <AnalysisResult a={result} />}
    </>
  );
}
