"use client";

import { Empty, ErrorBox, Loading, useApi } from "./ui";

export interface PlaybookItem {
  ref: number;
  passage_id: string;
  text: string;
  truncated: boolean;
  locator: string;
  applies_to: string;
  score: number;
  source: {
    name: string;
    publisher: string;
    url: string;
    version: string;
    retrieved_at: string;
    license_status: string;
  };
}
export interface PlaybookCase {
  id: string;
  event_date: string | null;
  title: string;
  organization: string;
  attack_type: string;
  company_statement: string | null;
  root_cause: string | null;
  impact: string | null;
  response_actions: string | null;
  media_claims: string | null;
  evidence_level: string;
  url: string;
}
export interface TwIncident {
  id: string;
  event_date: string;
  summary: string;
  category: string;
  kind: string;
  verification: string;
  industry: string;
  ai_related: boolean;
  international: boolean;
  news: { date: string | null; title: string; outlet: string | null; url: string }[];
}
export interface TwIncidentStats {
  categories: string[];
  total: number;
  confirmed: number;
  by_verification: Record<string, number>;
  by_category: Record<string, number>;
  period: { from: string; to: string };
  recent_confirmed: TwIncident[];
  source: { name: string; url: string; version: string; license_status: string } | null;
  note: string;
}
export interface PlaybookResp {
  tags: string[];
  method: string;
  disclaimer: string;
  phases: { phase: string; phase_zh: string; status: string; message: string | null; items: PlaybookItem[] }[];
  related_cases: PlaybookCase[];
  taiwan_incidents: TwIncidentStats | null;
}

const LICENSE_ZH: Record<string, string> = {
  public_law: "法規（不受著作權保護）",
  public_information: "NIST 公開資訊（已核對聲明）",
  tlp_clear: "TLP:CLEAR（已核對文件標示）",
  link_only: "僅連結",
  author_reported_permission: "經營者同意（作者回報）",
};

/** Only http(s) links are rendered as links (third-party data; the importer also rejects other schemes). */
export function safeHref(u: string): string | undefined {
  return /^https?:\/\//.test(u) ? u : undefined;
}

export function IncidentNews({ i }: { i: TwIncident }) {
  return (
    <div className="hint">
      {i.category}｜{i.industry}｜{i.verification}
      {i.international && "｜國際事件"}
      {i.news.slice(0, 2).map((n) => (
        <span key={n.url}>
          ｜
          <a href={safeHref(n.url)} target="_blank" rel="noopener noreferrer">
            {n.outlet ?? "新聞"}：{n.title}
          </a>
        </span>
      ))}
      {i.news.length > 2 && `（另有 ${i.news.length - 2} 則報導）`}
    </div>
  );
}

export function TaiwanIncidents({ tw }: { tw: TwIncidentStats }) {
  return (
    <div data-testid="tw-incidents">
      <h3>臺灣同類事件統計與近期案例</h3>
      <p>
        {tw.period.from} 至 {tw.period.to} 間，公開報導的「{tw.categories.join("、")}」類事件共{" "}
        <strong>{tw.total}</strong> 起，其中當事方已證實 <strong data-testid="tw-confirmed">{tw.confirmed}</strong> 起
        {Object.entries(tw.by_verification)
          .filter(([k, v]) => k !== "當事方已證實" && v > 0)
          .map(([k, v]) => `、${k} ${v} 起`)
          .join("")}
        。
      </p>
      {tw.recent_confirmed.length > 0 && (
        <ul>
          {tw.recent_confirmed.map((i) => (
            <li key={i.id} data-testid="tw-incident">
              <strong>{i.event_date}</strong>｜{i.summary}
              <IncidentNews i={i} />
            </li>
          ))}
        </ul>
      )}
      <p className="hint">
        {tw.note} 來源：
        {tw.source ? (
          <a href={safeHref(tw.source.url)} target="_blank" rel="noopener noreferrer">
            {tw.source.name}
          </a>
        ) : (
          "未登錄"
        )}
        {tw.source && `（${tw.source.version}）`}
      </p>
    </div>
  );
}

export function PlaybookView({ pb }: { pb: PlaybookResp }) {
  return (
    <div data-testid="playbook">
      <p className="hint">{pb.method}</p>
      {pb.phases.map((ph) => (
        <div key={ph.phase} style={{ marginBottom: 12 }}>
          <h3>{ph.phase_zh}</h3>
          {ph.items.length === 0 ? (
            <p className="muted" data-testid="abstain">
              {ph.message}
            </p>
          ) : (
            <ol start={ph.items[0].ref}>
              {ph.items.map((i) => (
                <li key={i.passage_id} data-testid="playbook-item">
                  <q>{i.text}</q>
                  {i.truncated && <span className="hint">（原句節錄）</span>}
                  <div className="hint">
                    [{i.ref}]{" "}
                    <a href={i.source.url} target="_blank" rel="noopener noreferrer">
                      {i.source.name}
                    </a>
                    ，{i.locator}｜{i.source.version}｜{LICENSE_ZH[i.source.license_status] ?? i.source.license_status}
                    ｜適用：{i.applies_to}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>
      ))}
      <h3>相關歷史案例（僅列來源揭露的事實）</h3>
      {pb.related_cases.length === 0 ? (
        <p className="muted">沒有標籤相符的案例。</p>
      ) : (
        <ul>
          {pb.related_cases.map((c) => (
            <li key={c.id} data-testid="kb-case">
              <strong>
                {c.event_date ?? "日期未揭露"}｜{c.organization}
              </strong>
              ：{c.attack_type}
              {c.company_statement && <div className="hint">公司揭露：{c.company_statement}</div>}
              {c.root_cause && <div className="hint">根本原因（公司所述）：{c.root_cause}</div>}
              {c.impact && <div className="hint">影響（公司所述）：{c.impact}</div>}
              {c.response_actions && (
                <div className="hint" data-testid="case-response">
                  應變與復原作為（公司所述）：{c.response_actions}
                </div>
              )}
              {c.media_claims && <div className="hint">媒體／第三方說法（未經公司確認）：{c.media_claims}</div>}
              <div className="hint">
                證據等級：{c.evidence_level}｜
                <a href={c.url} target="_blank" rel="noopener noreferrer">
                  來源
                </a>
              </div>
            </li>
          ))}
        </ul>
      )}
      {pb.taiwan_incidents && <TaiwanIncidents tw={pb.taiwan_incidents} />}
      <p className="hint">{pb.disclaimer}</p>
    </div>
  );
}

export default function FindingPlaybook({ findingId }: { findingId: string }) {
  const { data, error, loading } = useApi<PlaybookResp>(`/api/findings/${findingId}/playbook`);
  if (loading && !data) return <Loading label="檢索應變建議…" />;
  if (error) return <ErrorBox message={error} />;
  if (!data) return <Empty>沒有資料</Empty>;
  return <PlaybookView pb={data} />;
}
