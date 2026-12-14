"use client";

import FilePicker from "@/components/FilePicker";
import { Link } from "@/lib/router";
import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { AnalysisResult, AssetSelect, OriginSelect } from "@/components/findings";
import { Empty, ErrorBox, Loading, PageHeader, SeverityBadge, TableScroll, useApi } from "@/components/ui";
import { post } from "@/lib/api";
import { ANALYSIS_STATUS_ZH, KIND_ZH, fmtTime } from "@/lib/labels";
import type { Analysis, ToolStatus } from "@/lib/types";

const TOOLS = ["gitleaks", "semgrep", "osv-scanner", "trivy"];

export default function Scans() {
  const me = useMe();
  const history = useApi<Analysis[]>("/api/analyses?kind=code_scan");
  const sarifHist = useApi<Analysis[]>("/api/analyses?kind=sarif_import");
  const settings = useApi<{ scanners: ToolStatus[] }>("/api/settings");
  const [asset, setAsset] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [sarif, setSarif] = useState<File | null>(null);
  const [tools, setTools] = useState<string[]>(TOOLS);
  const [origin, setOrigin] = useState("authorized_real");
  const [result, setResult] = useState<Analysis | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function scan(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append("asset_id", asset);
      fd.append("tools", JSON.stringify(tools));
      fd.append("data_origin", origin);
      if (file) fd.append("file", file);
      const a = await post<Analysis>("/api/analyses/code-scan", fd);
      setResult(a);
      void history.reload();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function importSarif() {
    if (!sarif || !asset) return;
    setBusy(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append("asset_id", asset);
      fd.append("file", sarif);
      fd.append("data_origin", origin);
      setResult(await post<Analysis>("/api/analyses/sarif", fd));
      void sarifHist.reload();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const rows = [...(history.data ?? []), ...(sarifHist.data ?? [])].sort((a, b) =>
    b.created_at.localeCompare(a.created_at),
  );
  return (
    <>
      <PageHeader
        title="授權原始碼與依賴掃描"
        desc="僅能掃描已由管理者記錄授權的資產。掃描在獨立 worker 中進行：不安裝依賴、不建置、不執行受檢程式碼。"
      />
      <section className="card">
        <h2>掃描工具狀態</h2>
        {settings.loading ? (
          <Loading />
        ) : (
          <TableScroll label="掃描工具狀態">
            <table>
              <thead>
                <tr>
                  <th>工具</th>
                  <th>狀態</th>
                  <th>版本 / 原因</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>cybershield-secrets / cybershield-deps（內建）</td>
                  <td>
                    <span className="badge origin-real">可用</span>
                  </td>
                  <td>0.1.0（秘密樣式、依賴鎖版與本地情資比對）</td>
                </tr>
                {(settings.data?.scanners ?? []).map((t) => (
                  <tr key={t.name}>
                    <td>{t.name}</td>
                    <td>
                      {t.available ? (
                        <span className="badge origin-real">可用</span>
                      ) : (
                        <span className="badge neutral">不可用（unavailable）</span>
                      )}
                    </td>
                    <td>{t.available ? t.version : t.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
        <p className="hint">此狀態為 API 伺服器所在環境；實際掃描由 worker 容器執行，以掃描結果中的工具狀態為準。</p>
      </section>
      <form className="card" onSubmit={scan}>
        <h2>建立掃描工作</h2>
        <div className="row">
          <div>
            <label>資產（必須已授權）</label>
            <AssetSelect
              value={asset}
              onChange={setAsset}
              required
              filter={(a) => ["repository", "web_app", "other"].includes(a.type)}
            />
          </div>
          <div>
            <FilePicker
              label="原始碼 zip（選填）"
              accept=".zip"
              file={file}
              onChange={setFile}
              hint="未上傳時，使用資產登錄的授權工作區路徑。"
            />
          </div>
          <div>
            <label>資料來源標記</label>
            <OriginSelect value={origin} onChange={setOrigin} />
          </div>
        </div>
        <label>外部掃描工具</label>
        <div className="row">
          {TOOLS.map((t) => (
            <label key={t} style={{ fontWeight: 400 }}>
              <input
                type="checkbox"
                checked={tools.includes(t)}
                onChange={(e) => setTools(e.target.checked ? [...tools, t] : tools.filter((x) => x !== t))}
              />{" "}
              {t}
            </label>
          ))}
        </div>
        <div className="btn-row" style={{ marginTop: 16 }}>
          <button className="btn" type="submit" disabled={busy || !asset || !canWrite(me)}>
            {busy ? "送出中…" : "開始掃描"}
          </button>
        </div>
        <details className="subtle-section">
          <summary>已經用其他工具掃描過？匯入 SARIF 結果</summary>
          <div className="btn-row">
            <FilePicker ariaLabel="SARIF 檔案" accept=".sarif,.json" file={sarif} onChange={setSarif} />
            <button
              type="button"
              className="btn ghost"
              disabled={busy || !asset || !sarif || !canWrite(me)}
              onClick={() => void importSarif()}
            >
              匯入 SARIF 結果
            </button>
          </div>
          <p className="hint">需先在上方選擇資產。</p>
        </details>
      </form>
      {error && <ErrorBox message={error} />}
      {result && result.status === "queued" && (
        <div className="notice">
          已排入佇列，worker 執行完成後可於下方歷史紀錄查看結果（<Link href={`/analyses/${result.id}`}>查看此工作</Link>
          ）。
        </div>
      )}
      {result && result.status !== "queued" && <AnalysisResult a={result} />}
      <section className="card">
        <h2>掃描與匯入紀錄</h2>
        {history.error && <ErrorBox message={history.error} />}
        {rows.length === 0 ? (
          <Empty>尚無掃描紀錄。</Empty>
        ) : (
          <TableScroll label="掃描與匯入紀錄">
            <table>
              <thead>
                <tr>
                  <th>時間</th>
                  <th>類型</th>
                  <th>名稱</th>
                  <th>狀態</th>
                  <th>最高嚴重度</th>
                  <th>發現數</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.id}>
                    <td>{fmtTime(a.created_at)}</td>
                    <td>{KIND_ZH[a.kind]}</td>
                    <td>
                      <Link href={`/analyses/${a.id}`}>{a.title}</Link>
                    </td>
                    <td>{ANALYSIS_STATUS_ZH[a.status] ?? a.status}</td>
                    <td>
                      <SeverityBadge s={a.summary.level} />
                    </td>
                    <td>{a.summary.finding_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
        <button className="btn small ghost" onClick={() => void history.reload()}>
          重新整理
        </button>
      </section>
    </>
  );
}
