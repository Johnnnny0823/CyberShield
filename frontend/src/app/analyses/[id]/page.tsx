"use client";

import { useParams } from "next/navigation";
import { useEffect } from "react";
import { AnalysisResult } from "@/components/findings";
import { ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import type { Analysis } from "@/lib/types";

export default function AnalysisPage() {
  const { id } = useParams<{ id: string }>();
  const { data, error, loading, reload } = useApi<Analysis>(`/api/analyses/${id}`);
  const pending = data?.status === "queued" || data?.status === "running";
  useEffect(() => {
    if (!pending) return;
    const t = setInterval(() => void reload(), 3000);
    return () => clearInterval(t);
  }, [pending, reload]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return null;
  return (
    <>
      <PageHeader title={data.title} desc={`狀態：${data.status}`} />
      {pending && <Loading label="掃描工作執行中（每 3 秒自動更新）…" />}
      {data.job && (
        <section className="card">
          <h2>掃描工具執行狀態</h2>
          {data.job.error && <ErrorBox message={data.job.error} />}
          <table>
            <thead>
              <tr>
                <th>工具</th>
                <th>結果</th>
                <th>版本</th>
                <th>發現數</th>
                <th>說明</th>
              </tr>
            </thead>
            <tbody>
              {Object.values(data.job.tool_status ?? {}).map((t) => (
                <tr key={t.name} data-testid="tool-status">
                  <td>{t.name}</td>
                  <td>{t.state}</td>
                  <td>{t.version || "—"}</td>
                  <td>{t.result_count}</td>
                  <td>{t.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      {!pending && <AnalysisResult a={data} />}
    </>
  );
}
