"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { post } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await post("/api/auth/login", { email, password });
      router.replace("/");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <h1>CyberShield AI</h1>
        <p className="muted">中小企業資安風險管理平台</p>
        <label htmlFor="email">電子郵件</label>
        <input id="email" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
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
          <p role="alert" style={{ color: "var(--high)" }}>
            {error}
          </p>
        )}
        <button className="btn" type="submit" disabled={busy} style={{ width: "100%", marginTop: 16 }}>
          {busy ? "登入中…" : "登入"}
        </button>
        <p className="hint" style={{ marginTop: 14 }}>
          本地示範帳號由 <code>python -m app.cli seed-demo</code> 建立，資料皆標示為「示範資料」。
        </p>
      </form>
    </div>
  );
}
