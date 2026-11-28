"use client";

import { useState } from "react";
import { PlaybookView, type PlaybookCase, type PlaybookResp } from "@/components/Playbook";
import { ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { api } from "@/lib/api";

interface KbOverview {
  stats: { sources: number; passages: number; cases: number };
  sources: { key: string; name: string; publisher: string; url: string; version: string; retrieved_at: string; license_status: string; license_note: string }[];
  cases: PlaybookCase[];
}

const TAGS: [string, string][] = [
  ["phishing", "釣魚／社交工程"],
  ["ransomware", "勒索軟體"],
  ["credential_exposure", "憑證外洩"],
  ["supply_chain", "供應鏈"],
  ["data_leak", "資料外洩"],
  ["reporting", "通報與法規"],
];

export default function Knowledge() {
  const { data, error, loading } = useApi<KbOverview>("/api/kb");
  const [q, setQ] = useState("");
  const [tags, setTags] = useState<string[]>([]);
  const [pb, setPb] = useState<PlaybookResp | null>(null);
  const [err, setErr] = useState<string | null>(null);

  return (
    <>
      <PageHeader
        title="資安事件知識庫（Incident Intelligence）"
        desc="已查證來源的原文段落與臺灣公開資安事件。回答只引用來源原文，不使用生成模型；找不到足夠來源時會明確說無法確認。"
      />
      <form
        className="card"
        onSubmit={async (e) => {
          e.preventDefault();
          setErr(null);
          try {
            setPb(await api<PlaybookResp>(`/api/kb/search?q=${encodeURIComponent(q)}&tags=${tags.join(",")}`));
          } catch (x) {
            setErr((x as Error).message);
          }
        }}
      >
        <label htmlFor="kb-q">問題</label>
        <input id="kb-q" type="text" value={q} onChange={(e) => setQ(e.target.value)} maxLength={500} placeholder="例：勒索軟體加密了伺服器，第一步該做什麼" />
        <div className="row">
          {TAGS.map(([k, v]) => (
            <label key={k} style={{ fontWeight: 400, flex: "0 0 auto" }}>
              <input type="checkbox" checked={tags.includes(k)} onChange={(e) => setTags(e.target.checked ? [...tags, k] : tags.filter((t) => t !== k))} /> {v}
            </label>
          ))}
        </div>
        <button className="btn" type="submit" style={{ marginTop: 8 }}>
          檢索建議
        </button>
      </form>
      {err && <ErrorBox message={err} />}
      {pb && (
        <section className="card">
          <PlaybookView pb={pb} />
        </section>
      )}
      {loading && !data && <Loading />}
      {error && <ErrorBox message={error} />}
      {data && (
        <section className="card">
          <h2>
            資料來源登錄（{data.stats.sources} 個來源、{data.stats.passages} 段原文、{data.stats.cases} 個案例）
          </h2>
          <table>
            <thead>
              <tr>
                <th>來源</th>
                <th>版本</th>
                <th>取得日期</th>
                <th>授權判斷</th>
              </tr>
            </thead>
            <tbody>
              {data.sources.map((s) => (
                <tr key={s.key}>
                  <td>
                    <a href={s.url} target="_blank" rel="noopener noreferrer">{s.name}</a>
                    <div className="hint">{s.publisher}</div>
                  </td>
                  <td>{s.version}</td>
                  <td>{s.retrieved_at}</td>
                  <td className="hint">{s.license_note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </>
  );
}
