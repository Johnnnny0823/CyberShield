"use client";

import { Link } from "@/lib/router";
import { useEffect, useState } from "react";
import PasswordField, { pwLength } from "@/components/PasswordField";
import { post } from "@/lib/api";
import { fmtTime, ROLE_ZH } from "@/lib/labels";

interface LinkInfo {
  kind: "invite" | "reset";
  email: string;
  role: string | null;
  tenant_name: string;
  expires_at: string;
  existing_account: boolean;
  min_length: number;
}

/** Public page for one-time invitation / password-reset links. The token is in the URL fragment (#token=…),
 *  which browsers never send to servers or in Referer headers. */
export default function AcceptLink() {
  const [token, setToken] = useState<string | null>(null);
  const [info, setInfo] = useState<LinkInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const t = new URLSearchParams(location.hash.slice(1)).get("token");
    // Remove the token from the address bar / history once read.
    history.replaceState(null, "", location.pathname);
    if (!t) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setError("連結不完整，請確認你複製了完整的連結。");
      return;
    }
    setToken(t);
    post<LinkInfo>("/api/account-links/inspect", { token: t })
      .then(setInfo)
      .catch((e) => setError((e as Error).message));
  }, []);

  const existing = info?.kind === "invite" && info.existing_account;
  const ready = existing ? password.length > 0 : pwLength(password) >= (info?.min_length ?? 15) && password === confirm;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await post("/api/account-links/accept", { token, password, display_name: name || null });
      setDone(true);
    } catch (x) {
      setError((x as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-card" style={{ maxWidth: 460 }}>
        <h1>CyberShield AI</h1>
        {!info && !error && <p className="muted">確認連結中…</p>}
        {error && !info && (
          <>
            <p role="alert" className="form-error">
              {error}
            </p>
            <p>
              <Link href="/login">回到登入頁</Link>
            </p>
          </>
        )}
        {info && done && (
          <div data-testid="accept-done">
            <p className="form-ok">
              {info.kind === "invite" ? `已加入「${info.tenant_name}」。` : "新密碼已設定，所有裝置都已登出。"}
            </p>
            <Link className="btn block" href="/login">
              前往登入
            </Link>
          </div>
        )}
        {info && !done && (
          <form onSubmit={submit} data-testid="accept-form">
            <p className="muted">
              {info.kind === "invite" ? (
                <>
                  你被邀請加入 <strong>{info.tenant_name}</strong>，角色為 <strong>{ROLE_ZH[info.role ?? ""]}</strong>。
                </>
              ) : (
                <>為 {info.tenant_name} 的帳號設定新密碼。</>
              )}
            </p>
            <label>電子郵件</label>
            <input type="email" value={info.email} readOnly autoComplete="username" />
            {existing ? (
              <>
                <div className="callout">
                  這個電子郵件已經有 CyberShield AI 帳號。請輸入該帳號<strong>現有的密碼</strong>
                  確認是你本人，即可加入。
                </div>
                <PasswordField
                  label="現有的密碼"
                  value={password}
                  onChange={setPassword}
                  autoComplete="current-password"
                  showMeter={false}
                />
              </>
            ) : (
              <>
                {info.kind === "invite" && (
                  <>
                    <label htmlFor="acc-name">你的名稱（選填）</label>
                    <input
                      id="acc-name"
                      type="text"
                      maxLength={200}
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder={info.email.split("@")[0]}
                    />
                  </>
                )}
                <PasswordField label="設定密碼" value={password} onChange={setPassword} min={info.min_length} />
                <PasswordField label="再輸入一次" value={confirm} onChange={setConfirm} showMeter={false} />
                {confirm && confirm !== password && <p className="form-error">兩次輸入的密碼不一致</p>}
              </>
            )}
            {error && (
              <p role="alert" className="form-error">
                {error}
              </p>
            )}
            <button className="btn block" type="submit" disabled={busy || !ready}>
              {busy ? "處理中…" : info.kind === "invite" ? "加入" : "設定新密碼"}
            </button>
            <p className="hint">連結有效到 {fmtTime(info.expires_at)}，只能使用一次。</p>
          </form>
        )}
      </div>
    </div>
  );
}
