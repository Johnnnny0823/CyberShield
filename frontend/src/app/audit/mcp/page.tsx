"use client";

import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { AnalysisResult, AssetSelect, OriginSelect } from "@/components/findings";
import { ErrorBox, PageHeader } from "@/components/ui";
import { post } from "@/lib/api";
import type { Analysis } from "@/lib/types";

const SAMPLE = `{
  "mcpServers": {
    "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"] }
  }
}`;

export default function McpAudit() {
  const me = useMe();
  const [config, setConfig] = useState("");
  const [tools, setTools] = useState("");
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
        await post<Analysis>("/api/analyses/mcp", {
          config_json: config,
          tools_json: tools,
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
        title="MCP 設定與工具稽核"
        desc="貼上 MCP 設定檔（如 .mcp.json）與工具清單（tools/list 結果）。系統不會連線或啟動任何 MCP Server；秘密值在分析前即遮蔽，不保存原始設定。"
      />
      <form className="card" onSubmit={submit}>
        <label htmlFor="mcp-config">MCP 設定 JSON</label>
        <textarea
          id="mcp-config"
          className="code"
          value={config}
          onChange={(e) => setConfig(e.target.value)}
          placeholder={SAMPLE}
        />
        <label htmlFor="mcp-tools">工具清單 JSON（選填）</label>
        <textarea
          id="mcp-tools"
          className="code"
          value={tools}
          onChange={(e) => setTools(e.target.value)}
          placeholder='{"tools":[{"name":"...","description":"..."}]}'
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
          disabled={busy || (!config.trim() && !tools.trim()) || !canWrite(me)}
          style={{ marginTop: 12 }}
        >
          {busy ? "稽核中…" : "開始稽核"}
        </button>
      </form>
      {error && <ErrorBox message={error} />}
      {result && <AnalysisResult a={result} />}
    </>
  );
}
