"use client";

import { Link } from "@/lib/router";
import { useState } from "react";
import PasswordField, { MIN_PASSWORD, pwLength } from "@/components/PasswordField";
import { useApi } from "@/components/ui";
import { post } from "@/lib/api";

/** First-run setup (PRODUCT_USABILITY_REVIEW §9): create the company and its first owner in the browser. */
export default function Setup() {
  const { data, loading } = useApi<{ setup_needed: boolean; web_setup_enabled: boolean }>("/api/setup/status");
  const [code, setCode] = useState("");
  const [company, setCompany] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      await post("/api/setup", { code, company, email, display_name: name, password });
      setDone(true);
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-card" style={{ maxWidth: 480 }}>
        <h1>CyberShield AI 初始化</h1>
        {loading && !data && <p className="muted">檢查中…</p>}
        {data && !data.setup_needed && !done && (
          <>
            <p>系統已經初始化過了。</p>
            <Link className="btn block" href="/login">
              前往登入
            </Link>
          </>
        )}
        {data && data.setup_needed && !data.web_setup_enabled && (
          <p className="callout">
            網頁初始化未啟用。請由安裝的人執行 <code>setup.ps1</code>（Windows）或 <code>setup.sh</code>，或使用指令{" "}
            <code>docker compose exec -it api python -m app.cli create-tenant</code>。
          </p>
        )}
        {done && (
          <div data-testid="setup-done">
            <p className="form-ok">
              已建立公司與你的擁有者帳號。下一步建議：登入後到「我的帳號」開啟兩步驟驗證，再到「成員與邀請」邀請同事。
            </p>
            <Link className="btn block" href="/login">
              前往登入
            </Link>
          </div>
        )}
        {data?.web_setup_enabled && !done && (
          <form onSubmit={submit} data-testid="setup-form">
            <p className="muted">建立公司與第一個「擁有者」帳號。設定碼顯示在執行安裝指令的視窗裡，只能使用一次。</p>
            <label htmlFor="s-code">設定碼</label>
            <input
              id="s-code"
              type="text"
              autoComplete="off"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="XXXX-XXXX-XXXX-XXXX"
              required
            />
            <label htmlFor="s-company">公司名稱</label>
            <input
              id="s-company"
              type="text"
              value={company}
              onChange={(e) => setCompany(e.target.value)}
              required
              maxLength={200}
            />
            <label htmlFor="s-name">你的名字</label>
            <input
              id="s-name"
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
              maxLength={200}
            />
            <label htmlFor="s-email">電子郵件（登入帳號）</label>
            <input
              id="s-email"
              type="email"
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <PasswordField label="密碼" value={password} onChange={setPassword} />
            <PasswordField label="再輸入一次密碼" value={confirm} onChange={setConfirm} showMeter={false} />
            {confirm && confirm !== password && <p className="form-error">兩次輸入的密碼不一致</p>}
            {err && (
              <p role="alert" className="form-error">
                {err}
              </p>
            )}
            <button
              className="btn block"
              type="submit"
              disabled={busy || pwLength(password) < MIN_PASSWORD || password !== confirm}
            >
              {busy ? "建立中…" : "建立公司與帳號"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
