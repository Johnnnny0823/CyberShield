"use client";

import { useState } from "react";
import {
  IncidentNews,
  PlaybookView,
  type PlaybookCase,
  type PlaybookResp,
  type TwIncident,
} from "@/components/Playbook";
import { ErrorBox, Loading, PageHeader, TableScroll, useApi } from "@/components/ui";
import { api } from "@/lib/api";

interface KbOverview {
  stats: { sources: number; passages: number; cases: number; incidents: number };
  sources: {
    key: string;
    name: string;
    publisher: string;
    url: string;
    version: string;
    retrieved_at: string;
    license_status: string;
    license_note: string;
  }[];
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

interface IncidentList {
  total: number;
  items: TwIncident[];
  categories: { category: string; count: number }[];
  verifications: string[];
}

const PAGE = 20;

function TaiwanTimeline() {
  const [category, setCategory] = useState("");
  const [verification, setVerification] = useState("");
  const [year, setYear] = useState("");
  const [kw, setKw] = useState("");
  const [offset, setOffset] = useState(0);
  const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  if (category) params.set("category", category);
  if (verification) params.set("verification", verification);
  if (year) params.set("year", year);
  if (kw) params.set("q", kw);
  const { data, error, loading } = useApi<IncidentList>(`/api/kb/incidents?${params}`);
  const reset =
    <T,>(set: (v: T) => void) =>
    (v: T) => {
      set(v);
      setOffset(0);
    };
  const years = Array.from({ length: new Date().getFullYear() - 2015 }, (_, i) => String(new Date().getFullYear() - i));
  return (
    <section className="card" data-testid="tw-timeline">
      <h2>臺灣資安事件時間軸（第三方彙整）</h2>
      <p className="hint">
        資料來自
        ipas-quiz「臺灣資安事件時間軸」快照（經營者同意使用，約每週更新）。只列事件事實與新聞連結，內容以原始報導為準，本專案未逐筆查證。
      </p>
      <div className="row">
        <div>
          <label htmlFor="tw-cat">類別</label>
          <select id="tw-cat" value={category} onChange={(e) => reset(setCategory)(e.target.value)}>
            <option value="">全部</option>
            {data?.categories.map((c) => (
              <option key={c.category} value={c.category}>
                {c.category}（{c.count}）
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="tw-ver">查證狀態</label>
          <select id="tw-ver" value={verification} onChange={(e) => reset(setVerification)(e.target.value)}>
            <option value="">全部</option>
            {data?.verifications.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="tw-year">年份</label>
          <select id="tw-year" value={year} onChange={(e) => reset(setYear)(e.target.value)}>
            <option value="">全部</option>
            {years.map((y) => (
              <option key={y} value={y}>
                {y}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="tw-q">關鍵字</label>
          <input
            id="tw-q"
            type="text"
            maxLength={100}
            value={kw}
            onChange={(e) => reset(setKw)(e.target.value)}
            placeholder="例：銀行、醫院"
          />
        </div>
      </div>
      {error && <ErrorBox message={error} />}
      {loading && !data && <Loading />}
      {data && (
        <>
          <p className="hint" data-testid="tw-total">
            符合 {data.total} 起{data.total > 0 && `，顯示第 ${offset + 1}–${Math.min(offset + PAGE, data.total)} 起`}
          </p>
          <ul>
            {data.items.map((i) => (
              <li key={i.id} data-testid="tw-row">
                <strong>{i.event_date}</strong>｜{i.summary}
                <IncidentNews i={i} />
              </li>
            ))}
          </ul>
          <div className="row">
            <button
              className="btn ghost small"
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE))}
            >
              上一頁
            </button>
            <button
              className="btn ghost small"
              type="button"
              disabled={offset + PAGE >= data.total}
              onClick={() => setOffset(offset + PAGE)}
            >
              下一頁
            </button>
          </div>
        </>
      )}
    </section>
  );
}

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
        <input
          id="kb-q"
          type="text"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          maxLength={500}
          placeholder="例：勒索軟體加密了伺服器，第一步該做什麼"
        />
        <div className="row">
          {TAGS.map(([k, v]) => (
            <label key={k} style={{ fontWeight: 400, flex: "0 0 auto" }}>
              <input
                type="checkbox"
                checked={tags.includes(k)}
                onChange={(e) => setTags(e.target.checked ? [...tags, k] : tags.filter((t) => t !== k))}
              />{" "}
              {v}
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
            資料來源登錄（{data.stats.sources} 個來源、{data.stats.passages} 段原文、{data.stats.cases} 個案例、
            {data.stats.incidents} 起時間軸事件）
          </h2>
          <TableScroll label="資料來源登錄">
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
                      <a href={s.url} target="_blank" rel="noopener noreferrer">
                        {s.name}
                      </a>
                      <div className="hint">{s.publisher}</div>
                    </td>
                    <td>{s.version}</td>
                    <td>{s.retrieved_at}</td>
                    <td className="hint">{s.license_note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        </section>
      )}
      <TaiwanTimeline />
    </>
  );
}
