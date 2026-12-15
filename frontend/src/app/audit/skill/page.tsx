"use client";

import { useEffect, useState } from "react";
import FilePicker from "@/components/FilePicker";
import { canWrite, useMe } from "@/components/AppShell";
import { AnalysisResult, AssetSelect, OriginSelect } from "@/components/findings";
import { ErrorBox, PageHeader } from "@/components/ui";
import { post } from "@/lib/api";
import type { Analysis } from "@/lib/types";

interface Diff {
  previous_analysis_id: string;
  added_rules: string[];
  removed_rules: string[];
  added_files: string[];
  removed_files: string[];
  changed_files: string[];
}

export default function SkillAudit() {
  const me = useMe();
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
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
      const fd = new FormData();
      fd.append("file", file ?? new File([text], "SKILL.md", { type: "text/markdown" }));
      if (asset) fd.append("asset_id", asset);
      fd.append("data_origin", origin);
      setResult(await post<Analysis>("/api/analyses/skill", fd));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const [ghRepo, setGhRepo] = useState<string | null>(null);
  useEffect(() => {
    // Shortcut from the browser extension (Agent Supply Chain Guardian, ADR-028): the repo is never fetched
    // by the server; the user downloads the ZIP and uploads it here.
    const q = new URLSearchParams(location.search);
    const repo = q.get("repo") ?? "";
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (q.get("source") === "github" && /^[\w.-]{1,100}\/[\w.-]{1,100}$/.test(repo)) setGhRepo(repo);
  }, []);

  const diff = result?.input_meta?.diff as Diff | undefined;
  return (
    <>
      <PageHeader
        title="AI Skill 靜態稽核"
        desc="上傳 SKILL.md 或 Skill 資料夾的 zip。系統只解析文字：不安裝、不執行，拒絕路徑穿越、符號連結與壓縮炸彈。"
      />
      {ghRepo && (
        <div className="notice" data-testid="github-handoff">
          來自瀏覽器擴充功能：GitHub 專案 <strong>{ghRepo}</strong>。系統不會自動下載外部程式碼；請在 GitHub
          頁面使用「Code → Download ZIP」下載後，於下方上傳 zip 進行靜態稽核（不安裝、不執行）。
        </div>
      )}
      <form className="card" onSubmit={submit}>
        <FilePicker label="上傳檔案（.md 或 .zip，上限 10 MB）" accept=".md,.zip,.txt" file={file} onChange={setFile} />
        <label htmlFor="skill-text">或直接貼上 SKILL.md 內容</label>
        <textarea
          id="skill-text"
          className="code"
          value={text}
          onChange={(e) => setText(e.target.value)}
          disabled={!!file}
          placeholder={"---\nname: my-skill\ndescription: ...\n---\n"}
        />
        <div className="row">
          <div>
            <label>關聯資產（選填）</label>
            <AssetSelect value={asset} onChange={setAsset} />
          </div>
          <div>
            <label>資料來源標記</label>
            <OriginSelect value={origin} onChange={setOrigin} />
          </div>
        </div>
        <button
          className="btn"
          type="submit"
          disabled={busy || (!file && !text.trim()) || !canWrite(me)}
          style={{ marginTop: 12 }}
        >
          {busy ? "稽核中…" : "開始稽核"}
        </button>
      </form>
      {error && <ErrorBox message={error} />}
      {diff && (
        <section className="card">
          <h2>與上一版本比較</h2>
          <dl className="kv">
            <dt>新增風險規則</dt>
            <dd>{diff.added_rules.join("、") || "無"}</dd>
            <dt>消失的規則</dt>
            <dd>{diff.removed_rules.join("、") || "無"}</dd>
            <dt>變更檔案</dt>
            <dd>
              {[
                ...diff.added_files.map((f) => `+${f}`),
                ...diff.removed_files.map((f) => `-${f}`),
                ...diff.changed_files.map((f) => `~${f}`),
              ].join("、") || "無"}
            </dd>
          </dl>
        </section>
      )}
      {result && <AnalysisResult a={result} />}
    </>
  );
}
