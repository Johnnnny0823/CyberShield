"use client";

import { Link } from "@/lib/router";
import { useRouter } from "@/lib/router";
import { useState } from "react";
import { useApi } from "@/components/ui";
import { post } from "@/lib/api";

interface LoginResp {
  ok: boolean;
  mfa_required?: boolean;
  challenge?: string;
}

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const setup = useApi<{ setup_needed: boolean }>("/api/setup/status");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await post<LoginResp>("/api/auth/login", { email, password });
      if (r.mfa_required && r.challenge) {
        setPassword("");
        setChallenge(r.challenge);
      } else {
        router.replace("/");
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function verify(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await post("/api/auth/mfa/verify", { challenge, code });
      router.replace("/");
    } catch (err) {
      const msg = (err as Error).message;
      setError(msg);
      if (msg.includes("重新登入")) {
        setChallenge(null);
        setCode("");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-wrap">
      {challenge === null ? (
        <form className="login-card" onSubmit={submit}>
          <h1>CyberShield AI</h1>
          <p className="muted">中小企業資安風險管理平台</p>
          {setup.data?.setup_needed && (
            <p className="callout" data-testid="setup-hint">
              第一次使用？還沒有任何帳號。<Link href="/setup">建立公司與第一個帳號 →</Link>
            </p>
          )}
          <label htmlFor="email">電子郵件</label>
          <input
            id="email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
          <label htmlFor="password">密碼</label>
          <input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
          {error && (
            <p role="alert" className="form-error">
              {error}
            </p>
          )}
          <button className="btn block" type="submit" disabled={busy}>
            {busy ? "登入中…" : "登入"}
          </button>
          <p className="hint" style={{ marginTop: 14 }}>
            忘記密碼？請公司的管理者在「成員與邀請」產生重設連結。本地示範帳號由{" "}
            <code>python -m app.cli seed-demo</code> 建立，資料皆標示為「示範資料」。
          </p>
        </form>
      ) : (
        <form className="login-card" onSubmit={verify} data-testid="mfa-step">
          <h1>兩步驟驗證</h1>
          <p className="muted">
            {useRecovery
              ? "請輸入一組備用碼（每組只能用一次）。"
              : "請打開手機上的驗證器 App，輸入 CyberShield AI 顯示的 6 位數字。"}
          </p>
          <label htmlFor="code">{useRecovery ? "備用碼" : "驗證碼"}</label>
          <input
            id="code"
            type="text"
            inputMode={useRecovery ? "text" : "numeric"}
            autoComplete="one-time-code"
            className="code-input"
            placeholder={useRecovery ? "xxxxx-xxxxx" : "000000"}
            maxLength={useRecovery ? 20 : 6}
            value={code}
            onChange={(e) => setCode(useRecovery ? e.target.value : e.target.value.replace(/\D/g, ""))}
            autoFocus
            required
          />
          {error && (
            <p role="alert" className="form-error">
              {error}
            </p>
          )}
          <button className="btn block" type="submit" disabled={busy || code.length < 6}>
            {busy ? "驗證中…" : "驗證並登入"}
          </button>
          <div className="login-links">
            <button
              type="button"
              className="linkish"
              onClick={() => {
                setUseRecovery(!useRecovery);
                setCode("");
                setError(null);
              }}
            >
              {useRecovery ? "改用驗證器 App" : "手機不在身邊？改用備用碼"}
            </button>
            <button
              type="button"
              className="linkish"
              onClick={() => {
                setChallenge(null);
                setCode("");
                setError(null);
              }}
            >
              返回
            </button>
          </div>
        </form>
      )}
    </main>
  );
}
