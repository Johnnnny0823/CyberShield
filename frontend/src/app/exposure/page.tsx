"use client";

import FilePicker from "@/components/FilePicker";
import { Link } from "@/lib/router";
import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { AssetSelect, OriginSelect } from "@/components/findings";
import { Empty, ErrorBox, Loading, PageHeader, SeverityBadge, TableScroll, useApi } from "@/components/ui";
import { post } from "@/lib/api";
import { ORIGIN_ZH, fmtTime } from "@/lib/labels";
import type { Analysis } from "@/lib/types";

type Item = {
  id: string;
  title: string;
  rule_id: string;
  severity: string;
  priority: string;
  status: string;
  recommendation: string;
  first_seen: string;
  state: string;
  state_zh: string;
  state_reason: string;
  kind: string;
  kind_zh: string;
  source: string;
  task: {
    status: string;
    status_zh: string;
    due_date: string | null;
    overdue: boolean;
    external_owner: string | null;
    external_contact: string | null;
    fix_note: string | null;
    reason: string | null;
    risk_until: string | null;
  } | null;
};
type Imp = {
  id: string;
  created_at: string;
  tools: string[];
  scan_started: string | null;
  hosts_covered: number;
  ports_limited: boolean;
  out_of_scope_count: number;
  finding_count: number;
  data_origin: string;
};
type Report = {
  asset: { id: string; name: string; authorization_scope: string };
  latest: Imp | null;
  sources: { latest: Imp; previous: Imp | null }[];
  import_count: number;
  summary: Record<SectionKey | "fixed_now" | "unresolved" | "overdue" | "total", number>;
  sections: Record<SectionKey, Item[]>;
  state_labels: Record<SectionKey, string>;
  vendors: { name: string; contact: string | null; items: Item[] }[];
  limitations: string[];
  watermark: { tenant: string; exported_by: string; generated_at: string; data_origin: string | null };
};

type SectionKey =
  | "new"
  | "still_open"
  | "conflict"
  | "pending"
  | "undetermined"
  | "not_retested"
  | "manually_confirmed"
  | "verified_fixed"
  | "false_positive"
  | "accepted_risk";

const SECTION_HINT: Record<SectionKey, string> = {
  new: "同一來源較新的報告才出現的項目。",
  still_open: "同一來源的複測仍列出。",
  conflict: "不同來源對同一檢查項目、同一位置的結論不一致，請對照證據確認。",
  pending: "清單未再列出、或欄位改變而無法確定是否為同一項；需人工確認，系統不會自動結案。",
  undetermined:
    "證據不足以下結論：nmap 未回報此連接埠為 closed（未掃描、被過濾或主機無回應）、報告缺少掃描時間或先後順序無法確認、掃描未正常完成、較早的 closed 未在最新報告再次出現，或廠商清單沒有涵蓋此主機。缺少證據不代表已修補。",
  not_retested: "此來源只有一份報告，尚未複測。",
  manually_confirmed:
    "管理者確認已處置（另一位管理者，或單人企業冷卻期後的自我確認）。這是人工確認紀錄，不是掃描觀測，不能等同「已驗證修補」。",
  verified_fixed:
    "只限 nmap 服務曝險：較新的 nmap 報告明確回報該連接埠為 closed（連線被拒絕）。這只代表當次觀測時服務不再開放，不代表底層弱點已修補或主機整體安全。",
  false_positive: "",
  accepted_risk: "",
};
const ORDER: SectionKey[] = [
  "new",
  "still_open",
  "conflict",
  "pending",
  "undetermined",
  "not_retested",
  "manually_confirmed",
  "verified_fixed",
];

const FORMATS = [
  {
    v: "vuln_table",
    label: "弱點清單表格（CSV）",
    hint:
      "廠商報告的弱點清單 CSV（需有弱點名稱、IP/URL、風險等級等欄位；Excel 請另存為 CSV，UTF-8 或 Big5 皆可）。" +
      "相容性：中文廠商清單欄位已以測試資料驗證；Nessus／OpenVAS 的欄位名稱只依公開文件對應，尚未以真實匯出檔驗證；" +
      "Greenbone 25 的自訂 CSV（VT Name、數值 Severity）目前不支援，匯入會被拒絕。",
  },
  {
    v: "nmap_xml",
    label: "nmap XML 報告",
    hint: "以 nmap -oX 產生的檔案（已用 nmap 7.99 的實際輸出驗證）。只會讀取報告內容，系統不會執行掃描。",
  },
];

/** Pick the format from the file name; the user can still change it. */
function formatFor(name: string): string | null {
  const n = name.toLowerCase();
  if (n.endsWith(".xml")) return "nmap_xml";
  if (n.endsWith(".csv") || n.endsWith(".txt")) return "vuln_table";
  return null;
}

function ItemTable({ items, label, extra }: { items: Item[]; label: string; extra?: "reason" | "vendor" }) {
  if (items.length === 0) return <Empty>無。</Empty>;
  return (
    <TableScroll label={label}>
      <table>
        <thead>
          <tr>
            <th>優先</th>
            <th>嚴重度</th>
            <th>項目</th>
            <th>{extra === "reason" ? "理由" : "建議"}</th>
            <th>任務</th>
          </tr>
        </thead>
        <tbody>
          {items.map((i) => (
            <tr key={i.id}>
              <td>{i.priority}</td>
              <td>
                <SeverityBadge s={i.severity} />
              </td>
              <td>
                <Link href={`/findings/${i.id}`}>{i.title}</Link>
                <div className="hint">
                  {i.kind_zh}・來源 {i.source}・首次發現 {i.first_seen}
                  {i.state_reason && i.state_reason !== "verified_absent" && i.state_reason !== "earlier"
                    ? `・${i.state_reason}`
                    : ""}
                </div>
              </td>
              <td>
                {extra === "reason" ? (
                  <>
                    {i.task?.reason ?? "（未填寫）"}
                    {i.task?.risk_until && <div className="hint">重新檢視日 {i.task.risk_until}</div>}
                  </>
                ) : (
                  i.recommendation
                )}
              </td>
              <td>
                {i.task ? (
                  <>
                    {i.task.status_zh}
                    {i.task.external_owner && <div className="hint">負責廠商：{i.task.external_owner}</div>}
                    {i.task.due_date && (
                      <div className={i.task.overdue ? "hint overdue" : "hint"}>
                        期限 {i.task.due_date}
                        {i.task.overdue ? "（已逾期）" : ""}
                      </div>
                    )}
                  </>
                ) : (
                  <span className="hint">尚未建立任務</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}

function ImportLine({ title, a }: { title: string; a: Imp | null }) {
  if (!a) return null;
  return (
    <li>
      {title}：{fmtTime(a.created_at)} 匯入，來源 {a.tools.join("、") || "未記錄"}
      {a.scan_started ? `（掃描時間 ${a.scan_started}）` : ""}，涵蓋 {a.hosts_covered} 台主機
      {a.ports_limited ? "（只掃描部分連接埠）" : ""}，列出 {a.finding_count} 項
      {a.out_of_scope_count > 0 ? `；${a.out_of_scope_count} 台不在授權範圍、未匯入` : ""}。
    </li>
  );
}

function ExposureReport({ assetId }: { assetId: string }) {
  const r = useApi<Report>(`/api/assets/${assetId}/exposure-report`);
  if (r.loading) return <Loading />;
  if (r.error) return <ErrorBox message={r.error} />;
  const d = r.data;
  if (!d) return null;
  if (!d.latest) return <Empty>此資產尚未匯入任何曝險或弱點報告。</Empty>;
  const s = d.summary;
  return (
    <section className="card report">
      <div className="report-head">
        <div>
          <h2>外部曝險改善報告：{d.asset.name}</h2>
          <p className="hint">授權範圍：{d.asset.authorization_scope}</p>
        </div>
        <button type="button" className="btn ghost no-print" onClick={() => window.print()}>
          列印／存成 PDF
        </button>
      </div>
      {d.watermark.data_origin && d.watermark.data_origin !== "authorized_real" && (
        <div className="notice">本報告內容為{ORIGIN_ZH[d.watermark.data_origin]}，不是實際資產的檢測結果。</div>
      )}
      <div className="stat-row">
        <div className="stat">
          <div className="num">{s.unresolved}</div>
          <div className="lbl">尚未結案</div>
        </div>
        <div className="stat">
          <div className="num">{s.new}</div>
          <div className="lbl">本次新發現</div>
        </div>
        <div className="stat">
          <div className="num">{s.pending}</div>
          <div className="lbl">待確認</div>
        </div>
        <div className="stat">
          <div className="num">{s.conflict}</div>
          <div className="lbl">證據衝突</div>
        </div>
        <div className="stat">
          <div className="num">{s.fixed_now}</div>
          <div className="lbl">本次驗證已修補</div>
        </div>
        <div className="stat">
          <div className="num">{s.accepted_risk}</div>
          <div className="lbl">接受風險</div>
        </div>
        <div className="stat">
          <div className="num">{s.false_positive}</div>
          <div className="lbl">誤判</div>
        </div>
        <div className="stat">
          <div className="num">{s.overdue}</div>
          <div className="lbl">已逾期</div>
        </div>
      </div>
      <ul className="hint">
        {d.sources.map((src) => (
          <li key={src.latest.id} style={{ listStyle: "none" }}>
            <ul>
              <ImportLine title={`${src.latest.tools.join("、")}：本次報告`} a={src.latest} />
              <ImportLine title="上次報告" a={src.previous} />
            </ul>
          </li>
        ))}
      </ul>
      {d.sources.every((src) => !src.previous) && (
        <p className="hint">每個來源都只匯入過一份報告；修補後匯入同來源的新報告，才會出現前後比較。</p>
      )}
      {d.sources.length > 1 && (
        <p className="hint">
          「本次新發現」「本次驗證已修補」是各來源分別與自己的上一份報告比較的結果；不同來源的結論可能不一致，請以證據為準。
        </p>
      )}

      {ORDER.map((k) =>
        k === "new" || k === "still_open" || k === "pending" || k === "verified_fixed" || s[k] > 0 ? (
          <div key={k}>
            <h3>
              {d.state_labels[k]}（{s[k]}）
            </h3>
            <p className="hint">{SECTION_HINT[k]}</p>
            <ItemTable items={d.sections[k]} label={d.state_labels[k]} />
          </div>
        ) : null,
      )}
      <h3>誤判清單（{s.false_positive}）</h3>
      <ItemTable items={d.sections.false_positive} label="誤判清單" extra="reason" />
      <h3>接受風險／排除清單（{s.accepted_risk}）</h3>
      <ItemTable items={d.sections.accepted_risk} label="接受風險清單" extra="reason" />

      <h3>請廠商回覆</h3>
      {d.vendors.length === 0 ? (
        <Empty>沒有指定給外部廠商的未完成項目。可在改善任務中填寫「負責廠商」。</Empty>
      ) : (
        d.vendors.map((v) => (
          <div key={v.name} className="vendor-block">
            <p>
              <b>{v.name}</b>
              {v.contact ? `（聯絡窗口：${v.contact}）` : ""}：請針對以下 {v.items.length}{" "}
              項回覆處理方式與預計完成日期，完成後提供複測報告。
            </p>
            <ItemTable items={v.items} label={`${v.name} 待回覆`} />
          </div>
        ))
      )}

      <h3>名詞說明</h3>
      <ul className="hint">
        <li>nmap：常見的連接埠掃描工具；它的報告列出哪些服務對外開放。本系統只讀取報告，不執行掃描。</li>
        <li>連接埠（例如 3389/tcp）：服務接受連線的編號，tcp 是連線方式。</li>
        <li>closed／filtered：closed 表示連線被拒絕（服務已不在）；filtered 表示沒有回應，無法判斷服務是否還在。</li>
        <li>CVE：公開弱點的國際編號，例如 CVE-2024-6387。</li>
      </ul>
      <h3>說明與限制</h3>
      <ul className="hint">
        {d.limitations.map((l) => (
          <li key={l}>{l}</li>
        ))}
      </ul>
      <p className="watermark">
        {d.watermark.tenant}｜匯出者 {d.watermark.exported_by}｜產生時間 {fmtTime(d.watermark.generated_at)}
        ｜CyberShield AI
      </p>
    </section>
  );
}

export default function Exposure() {
  const me = useMe();
  const [asset, setAsset] = useState("");
  const [fmt, setFmt] = useState("vuln_table");
  const [file, setFile] = useState<File | null>(null);
  const [tool, setTool] = useState("");
  const [covered, setCovered] = useState("");
  const [origin, setOrigin] = useState("authorized_real");
  const [result, setResult] = useState<Analysis | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reportKey, setReportKey] = useState(0);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!file || !asset) return;
    setBusy(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append("asset_id", asset);
      fd.append("report_format", fmt);
      fd.append("file", file);
      fd.append("source_tool", tool);
      fd.append("covered_hosts", covered);
      fd.append("data_origin", origin);
      setResult(await post<Analysis>("/api/analyses/exposure-import", fd));
      setReportKey((k) => k + 1);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const meta = (result?.input_meta ?? {}) as { out_of_scope_count?: number; skipped_info?: number; bad_rows?: number };
  return (
    <>
      <PageHeader
        title="外部曝險改善"
        desc="匯入你已經拿到的弱點清單（CSV）或 nmap XML 報告，整理成改善任務；修補後匯入同來源的新報告，系統比對前後差異並產生報告。本頁不執行任何掃描。"
      />
      <form className="card no-print" onSubmit={submit}>
        <h2>匯入報告</h2>
        <div className="row">
          <div>
            <label htmlFor="exp-asset">
              資產（必須已授權，且授權範圍需填 IP、網段或主機名稱；可到<Link href="/assets">企業資產</Link>
              記錄或更新授權）
            </label>
            <AssetSelect
              id="exp-asset"
              value={asset}
              onChange={setAsset}
              required
              filter={(a) => ["server", "domain", "web_app", "other"].includes(a.type)}
            />
          </div>
          <div>
            <label htmlFor="fmt">報告格式</label>
            <select id="fmt" value={fmt} onChange={(e) => setFmt(e.target.value)}>
              {FORMATS.map((f) => (
                <option key={f.v} value={f.v}>
                  {f.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="exp-origin">資料來源標記</label>
            <OriginSelect id="exp-origin" value={origin} onChange={setOrigin} />
          </div>
        </div>
        <p className="hint">{FORMATS.find((f) => f.v === fmt)?.hint}</p>
        <div className="row">
          <div>
            <FilePicker
              label="報告檔案"
              accept=".xml,.csv,.txt"
              file={file}
              onChange={(f) => {
                setFile(f);
                const guess = f && formatFor(f.name);
                if (guess) setFmt(guess);
              }}
            />
          </div>
          {fmt === "vuln_table" && (
            <div>
              <label htmlFor="tool">報告來源（廠商或工具名稱）</label>
              <input
                id="tool"
                type="text"
                style={{ width: "100%" }}
                value={tool}
                maxLength={80}
                onChange={(e) => setTool(e.target.value)}
                placeholder="例如：某某資安公司、Nessus"
                required
              />
              <p className="hint">複測報告請用相同名稱，系統才會比對前後差異。</p>
            </div>
          )}
        </div>
        <details className="subtle-section">
          <summary>這是複測報告，而且有主機已經沒有任何弱點？</summary>
          <label htmlFor="covered">本次報告有檢測、但清單中沒出現的主機（以空白或逗號分隔）</label>
          <textarea
            id="covered"
            rows={2}
            value={covered}
            maxLength={20000}
            onChange={(e) => setCovered(e.target.value)}
            placeholder="203.0.113.4, erp.example.com"
          />
          <p className="hint">
            只有列在這裡、且在授權範圍內的主機，先前的發現事項若未再列出，會標記為「待確認」，需由人工對照報告確認後才結案；
            弱點清單未再列出不會自動標記為已修補。
          </p>
        </details>
        <div className="btn-row" style={{ marginTop: 16 }}>
          <button className="btn" type="submit" disabled={busy || !asset || !file || !canWrite(me)}>
            {busy ? "匯入中…" : "匯入"}
          </button>
        </div>
      </form>
      {error && <ErrorBox message={error} />}
      {result && (
        <div className="notice no-print">
          已匯入 {result.summary.finding_count} 項（<Link href={`/analyses/${result.id}`}>查看匯入結果</Link>）。
          {meta.out_of_scope_count ? ` ${meta.out_of_scope_count} 台主機不在授權範圍，未匯入。` : ""}
          {meta.skipped_info ? ` 略過資訊等級 ${meta.skipped_info} 筆。` : ""}
          {meta.bad_rows ? ` ${meta.bad_rows} 列缺少必要欄位或風險等級無法辨識。` : ""}
        </div>
      )}
      {asset ? (
        <ExposureReport key={`${asset}-${reportKey}`} assetId={asset} />
      ) : (
        <p className="hint">選擇資產後顯示改善報告。</p>
      )}
    </>
  );
}
