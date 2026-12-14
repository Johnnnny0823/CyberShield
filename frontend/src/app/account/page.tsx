"use client";

import { useState } from "react";
import { useMe } from "@/components/AppShell";
import PasswordField, { MIN_PASSWORD, MIN_PASSWORD_WITH_MFA, pwLength } from "@/components/PasswordField";
import { ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { post } from "@/lib/api";
import { ROLE_ZH } from "@/lib/labels";

interface MfaStatus {
  available: boolean;
  enabled: boolean;
  recovery_codes_left: number;
  recommended: boolean;
  password_requires_mfa: boolean;
}
interface Setup {
  secret: string;
  otpauth_uri: string;
  qr_svg: string;
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const text = codes.join("\n");
  return (
    <div className="callout warn" data-testid="recovery-codes">
      <strong>請現在保存這 10 組備用碼</strong>
      <p>手機遺失或換機時，可用備用碼登入，每組只能用一次。這些備用碼只會顯示這一次，關閉後就看不到了。</p>
      <ol className="codes">
        {codes.map((c) => (
          <li key={c}>
            <code>{c}</code>
          </li>
        ))}
      </ol>
      <div className="btn-row">
        <button type="button" className="btn ghost" onClick={() => void navigator.clipboard.writeText(text)}>
          複製
        </button>
        <a
          className="btn ghost"
          download="cybershield-recovery-codes.txt"
          href={`data:text/plain;charset=utf-8,${encodeURIComponent(`CyberShield AI 備用碼（每組限用一次）\n\n${text}\n`)}`}
        >
          下載成文字檔
        </a>
      </div>
      <label className="check">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />{" "}
        我已經把備用碼存在安全的地方
      </label>
      <button type="button" className="btn" disabled={!saved} onClick={onDone}>
        完成
      </button>
    </div>
  );
}

function ChangePassword({ min }: { min: number }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const mismatch = confirm.length > 0 && confirm !== next;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    setBusy(true);
    try {
      const r = await post<{ other_sessions_revoked: number }>("/api/account/password", {
        current_password: current,
        new_password: next,
      });
      setMsg(`密碼已更新。${r.other_sessions_revoked ? `其他 ${r.other_sessions_revoked} 個裝置已被登出。` : ""}`);
      setCurrent("");
      setNext("");
      setConfirm("");
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <h2>密碼</h2>
      <p className="muted">不會要求定期更換；只有懷疑密碼外洩時才需要更換。更換後，其他裝置會自動登出。</p>
      <form onSubmit={submit} className="form-narrow" data-testid="change-password">
        <PasswordField
          label="目前的密碼"
          value={current}
          onChange={setCurrent}
          autoComplete="current-password"
          showMeter={false}
        />
        <PasswordField label="新密碼" value={next} onChange={setNext} min={min} />
        <PasswordField label="再輸入一次新密碼" value={confirm} onChange={setConfirm} showMeter={false} />
        {mismatch && <p className="form-error">兩次輸入的新密碼不一致</p>}
        {err && (
          <p role="alert" className="form-error">
            {err}
          </p>
        )}
        {msg && (
          <p role="status" className="form-ok">
            {msg}
          </p>
        )}
        <button className="btn" type="submit" disabled={busy || !current || pwLength(next) < min || next !== confirm}>
          {busy ? "更新中…" : "更新密碼"}
        </button>
      </form>
    </section>
  );
}

function TwoStep({ api }: { api: ReturnType<typeof useApi<MfaStatus>> }) {
  const { data, error, loading, reload } = api;
  const [newPw, setNewPw] = useState("");
  const [askNewPw, setAskNewPw] = useState(false);
  const [stage, setStage] = useState<"idle" | "password" | "scan" | "codes">("idle");
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<Setup | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [manage, setManage] = useState<"none" | "disable" | "regen">("none");

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return null;

  async function run(fn: () => Promise<void>) {
    setErr(null);
    setBusy(true);
    try {
      await fn();
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const errBox = err && (
    <p role="alert" className="form-error">
      {err}
    </p>
  );

  return (
    <section className="card" data-testid="two-step">
      <div className="section-head">
        <h2>兩步驟驗證</h2>
        <span className={data.enabled ? "badge ok" : "badge warn"} data-testid="mfa-badge">
          {data.enabled ? "已啟用" : "未啟用"}
        </span>
      </div>
      <p className="muted">
        登入時除了密碼，還要輸入手機驗證器 App（Google Authenticator、Microsoft Authenticator 等）上的 6
        位數字。即使密碼外洩，別人也無法登入；啟用後，密碼最短只要 8 個字元。
        {data.recommended && !data.enabled && <strong> 你是管理者，強烈建議啟用。</strong>}
      </p>
      {!data.available && (
        <div className="callout">伺服器尚未設定加密金鑰（CS_MFA_ENCRYPTION_KEY），暫時無法使用。請聯絡系統管理者。</div>
      )}

      {data.available && !data.enabled && stage === "idle" && (
        <button className="btn" onClick={() => setStage("password")}>
          開始設定
        </button>
      )}

      {stage === "password" && (
        <form
          className="form-narrow"
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              setSetup(await post<Setup>("/api/account/mfa/setup", { current_password: password }));
              setPassword("");
              setStage("scan");
            });
          }}
        >
          <ol className="steps">
            <li className="active">確認密碼</li>
            <li>掃描 QR code</li>
            <li>保存備用碼</li>
          </ol>
          <PasswordField
            label="為了安全，請再輸入一次目前的密碼"
            value={password}
            onChange={setPassword}
            autoComplete="current-password"
            showMeter={false}
          />
          {errBox}
          <div className="btn-row">
            <button className="btn" type="submit" disabled={busy || !password}>
              下一步
            </button>
            <button type="button" className="btn ghost" onClick={() => setStage("idle")}>
              取消
            </button>
          </div>
        </form>
      )}

      {stage === "scan" && setup && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              const r = await post<{ recovery_codes: string[] }>("/api/account/mfa/enable", { code });
              setCodes(r.recovery_codes);
              setCode("");
              setSetup(null);
              setStage("codes");
            });
          }}
        >
          <ol className="steps">
            <li className="done">確認密碼</li>
            <li className="active">掃描 QR code</li>
            <li>保存備用碼</li>
          </ol>
          <div className="mfa-setup">
            {/* QR is an SVG generated by the server from our own data; rendered as an image, never as HTML. */}
            <img
              className="qr"
              alt="用驗證器 App 掃描這個 QR code"
              src={`data:image/svg+xml;base64,${btoa(setup.qr_svg)}`}
              width={200}
              height={200}
              data-testid="mfa-qr"
            />
            <div>
              <p>1. 打開手機上的驗證器 App，選擇「新增帳號 → 掃描 QR code」。</p>
              <p>
                無法掃描？改選「手動輸入金鑰」，輸入：
                <br />
                <code className="secret" data-testid="mfa-secret">
                  {setup.secret.match(/.{1,4}/g)?.join(" ")}
                </code>
              </p>
              <p>2. 輸入 App 上顯示的 6 位數字：</p>
              <input
                aria-label="驗證碼"
                className="code-input"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                placeholder="000000"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              />
              {errBox}
              <div className="btn-row">
                <button className="btn" type="submit" disabled={busy || code.length !== 6}>
                  啟用
                </button>
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => {
                    setStage("idle");
                    setSetup(null);
                  }}
                >
                  取消
                </button>
              </div>
            </div>
          </div>
        </form>
      )}

      {stage === "codes" && (
        <RecoveryCodes
          codes={codes}
          onDone={() => {
            setCodes([]);
            setStage("idle");
            void reload();
          }}
        />
      )}

      {data.enabled && stage === "idle" && (
        <>
          <p>
            剩餘備用碼：<strong>{data.recovery_codes_left}</strong> 組
            {data.recovery_codes_left <= 3 && "（快用完了，建議重新產生）"}
          </p>
          {manage === "none" && (
            <div className="btn-row">
              <button className="btn ghost" onClick={() => setManage("regen")}>
                重新產生備用碼
              </button>
              <button className="btn ghost danger-text" onClick={() => setManage("disable")}>
                停用兩步驟驗證
              </button>
            </div>
          )}
          {manage !== "none" && (
            <form
              className="form-narrow"
              onSubmit={(e) => {
                e.preventDefault();
                void run(async () => {
                  if (manage === "regen") {
                    const r = await post<{ recovery_codes: string[] }>("/api/account/mfa/recovery-codes", { code });
                    setCodes(r.recovery_codes);
                    setStage("codes");
                  } else {
                    const needNew = data.password_requires_mfa || askNewPw;
                    try {
                      await post("/api/account/mfa/disable", {
                        current_password: password,
                        code,
                        new_password: needNew ? newPw : null,
                      });
                    } catch (x) {
                      if ((x as Error).message.includes("15")) setAskNewPw(true);
                      throw x;
                    }
                    setNewPw("");
                    setAskNewPw(false);
                    await reload();
                  }
                  setManage("none");
                  setCode("");
                  setPassword("");
                });
              }}
            >
              {manage === "disable" && (
                <PasswordField
                  label="目前的密碼"
                  value={password}
                  onChange={setPassword}
                  autoComplete="current-password"
                  showMeter={false}
                />
              )}
              {manage === "disable" && (data.password_requires_mfa || askNewPw) && (
                <>
                  <div className="callout">
                    你目前的密碼少於 15 個字元。停用兩步驟驗證後密碼就是唯一的保護，所以需要同時換成至少 15
                    個字元的新密碼。
                  </div>
                  <PasswordField
                    label="新密碼（至少 15 個字元）"
                    value={newPw}
                    onChange={setNewPw}
                    min={MIN_PASSWORD}
                  />
                </>
              )}
              <label htmlFor="manage-code">驗證碼或備用碼</label>
              <input
                id="manage-code"
                type="text"
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
              {errBox}
              <div className="btn-row">
                <button
                  className={manage === "disable" ? "btn danger" : "btn"}
                  type="submit"
                  disabled={busy || code.length < 6}
                >
                  {manage === "disable" ? "確認停用" : "產生新的備用碼"}
                </button>
                <button type="button" className="btn ghost" onClick={() => setManage("none")}>
                  取消
                </button>
              </div>
            </form>
          )}
        </>
      )}
    </section>
  );
}

export default function Account() {
  const me = useMe();
  const mfaApi = useApi<MfaStatus>("/api/account/mfa");
  if (!me) return null;
  return (
    <>
      <PageHeader title="我的帳號" desc="管理你自己的密碼與登入安全設定。" />
      <section className="card">
        <h2>基本資料</h2>
        <dl className="kv">
          <dt>名稱</dt>
          <dd>{me.user.display_name}</dd>
          <dt>電子郵件</dt>
          <dd>{me.user.email}</dd>
          <dt>目前企業</dt>
          <dd>{me.tenant.name}</dd>
          <dt>角色</dt>
          <dd>{ROLE_ZH[me.role]}</dd>
        </dl>
      </section>
      <TwoStep api={mfaApi} />
      <ChangePassword min={mfaApi.data?.enabled ? MIN_PASSWORD_WITH_MFA : MIN_PASSWORD} />
    </>
  );
}
