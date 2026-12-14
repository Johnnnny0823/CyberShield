"use client";

import { useState } from "react";
import { FindingTable } from "@/components/findings";
import { ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { MODULE_ZH, SEVERITY_ZH, STATUS_ZH } from "@/lib/labels";
import type { FindingBrief } from "@/lib/types";

export default function Findings() {
  const [status, setStatus] = useState("open,needs_confirmation");
  const [severity, setSeverity] = useState("");
  const [module, setModule] = useState("");
  const [category, setCategory] = useState("");
  const qs = new URLSearchParams(Object.entries({ status, severity, module, category }).filter(([, v]) => v));
  const { data, error, loading, reload } = useApi<FindingBrief[]>(`/api/findings?${qs}`);
  return (
    <>
      <PageHeader
        title="發現事項"
        desc="所有來源的風險，依序位規則排序（優先等級 P1 最高）。點選可查看證據、排序理由與人工決策。"
      />
      <div className="card row filters">
        <div>
          <label htmlFor="f-status">狀態</label>
          <select id="f-status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="open,needs_confirmation">待處理 + 待確認</option>
            <option value="">全部</option>
            {Object.entries(STATUS_ZH).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="f-sev">嚴重度</label>
          <select id="f-sev" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">全部</option>
            {["critical", "high", "medium", "low", "info"].map((s) => (
              <option key={s} value={s}>
                {SEVERITY_ZH[s]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="f-mod">來源</label>
          <select id="f-mod" value={module} onChange={(e) => setModule(e.target.value)}>
            <option value="">全部</option>
            {Object.entries(MODULE_ZH).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="f-cat">分類</label>
          <select id="f-cat" value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">全部</option>
            <option value="security">資安</option>
            <option value="quality">程式碼品質</option>
          </select>
        </div>
      </div>
      {loading && !data && <Loading />}
      {error && <ErrorBox message={error} onRetry={reload} />}
      {data && <FindingTable rows={data} empty="沒有符合條件的發現事項。" />}
    </>
  );
}
