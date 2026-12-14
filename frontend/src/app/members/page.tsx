"use client";

import { useState } from "react";
import { canWrite, useMe } from "@/components/AppShell";
import { Empty, ErrorBox, Loading, PageHeader, useApi } from "@/components/ui";
import { del, post } from "@/lib/api";
import { fmtTime, ROLE_ZH } from "@/lib/labels";

interface Member {
  id: string;
  email: string;
  display_name: string;
  role: string;
  is_active: boolean;
  mfa_enabled: boolean;
  password_changed_at: string | null;
  is_self: boolean;
}
interface Invite {
  id: string;
  kind: string;
  email: string;
  role: string | null;
  created_at: string;
  expires_at: string;
  token?: string;
}

const linkFor = (token: string) => `${location.origin}/account/accept#token=${token}`;

function OneTimeLink({
  title,
  link,
  note,
  onClose,
}: {
  title: string;
  link: string;
  note: string;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="callout warn" data-testid="one-time-link">
      <strong>{title}</strong>
      <p>{note}</p>
      <div className="link-box">
        <input type="text" readOnly value={link} aria-label="一次性連結" onFocus={(e) => e.target.select()} />
        <button
          type="button"
          className="btn"
          onClick={() => {
            void navigator.clipboard.writeText(link);
            setCopied(true);
          }}
        >
          {copied ? "已複製" : "複製連結"}
        </button>
      </div>
      <p className="hint">
        這個連結只會顯示這一次。請用你信任的管道（例如當面、公司內部通訊軟體）傳給對方，不要貼在公開的地方。
      </p>
      <button type="button" className="btn ghost small" onClick={onClose}>
        關閉
      </button>
    </div>
  );
}

export default function Members() {
  const me = useMe();
  const isAdmin = canWrite(me, "admin");
  const members = useApi<Member[]>(isAdmin ? "/api/users" : null);
  const invites = useApi<Invite[]>(isAdmin ? "/api/users/invitations" : null);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("analyst");
  const [link, setLink] = useState<{ title: string; link: string; note: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!isAdmin) return <Empty>成員管理僅限管理者以上角色。</Empty>;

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

  const roles = ["admin", "analyst", "viewer"]; // owner is never granted by invitation

  return (
    <>
      <PageHeader
        title="成員與邀請"
        desc="以一次性連結邀請成員，由對方自己設定密碼；管理者不會知道任何人的密碼。忘記密碼或遺失手機時，也在這裡處理。"
      />

      <section className="card">
        <h2>邀請新成員</h2>
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              const r = await post<Invite>("/api/users/invitations", { email, role });
              setLink({
                title: `邀請連結已建立：${r.email}（${ROLE_ZH[r.role ?? ""]}）`,
                link: linkFor(r.token!),
                note: `對方打開連結後自己設定密碼即可加入。24 小時內有效（到 ${fmtTime(r.expires_at)}），只能使用一次。`,
              });
              setEmail("");
              await invites.reload();
            });
          }}
        >
          <div>
            <label htmlFor="inv-email">電子郵件</label>
            <input
              id="inv-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@company.com"
            />
          </div>
          <div style={{ maxWidth: 200 }}>
            <label htmlFor="inv-role">角色</label>
            <select id="inv-role" value={role} onChange={(e) => setRole(e.target.value)}>
              {roles.map((r) => (
                <option key={r} value={r}>
                  {ROLE_ZH[r]}
                </option>
              ))}
            </select>
          </div>
          <div style={{ flex: "0 0 auto" }}>
            <button className="btn" type="submit" disabled={busy}>
              建立邀請連結
            </button>
          </div>
        </form>
        <p className="hint">管理者：可管理成員與設定；分析人員：可執行檢查與處理發現事項；檢視者：只能查看。</p>
        {err && (
          <p role="alert" className="form-error">
            {err}
          </p>
        )}
        {link && <OneTimeLink {...link} onClose={() => setLink(null)} />}
      </section>

      <section className="card">
        <h2>成員</h2>
        {members.loading && !members.data && <Loading />}
        {members.error && <ErrorBox message={members.error} onRetry={members.reload} />}
        {members.data && (
          <div className="table-wrap">
            <table className="readable" data-testid="members-table">
              <thead>
                <tr>
                  <th>成員</th>
                  <th className="nowrap">角色</th>
                  <th className="nowrap">兩步驟驗證</th>
                  <th className="nowrap">密碼最後更新</th>
                  <th className="nowrap">操作</th>
                </tr>
              </thead>
              <tbody>
                {members.data.map((m) => (
                  <tr key={m.id}>
                    <td>
                      {m.display_name}
                      {m.is_self && (
                        <span className="badge neutral" style={{ marginLeft: 6 }}>
                          你
                        </span>
                      )}
                      <span className="sub">{m.email}</span>
                    </td>
                    <td className="nowrap">{ROLE_ZH[m.role]}</td>
                    <td className="nowrap">
                      <span className={m.mfa_enabled ? "badge ok" : "badge warn"}>
                        {m.mfa_enabled ? "已啟用" : "未啟用"}
                      </span>
                    </td>
                    <td className="nowrap">{m.password_changed_at ? fmtTime(m.password_changed_at) : "—"}</td>
                    <td>
                      {m.is_self ? (
                        <a href="/account">到「我的帳號」管理</a>
                      ) : (
                        <div className="btn-row" style={{ marginTop: 0 }}>
                          <button
                            className="btn ghost small"
                            disabled={busy}
                            onClick={() =>
                              void run(async () => {
                                const r = await post<Invite>(`/api/users/${m.id}/reset-link`);
                                setLink({
                                  title: `密碼重設連結：${m.email}`,
                                  link: linkFor(r.token!),
                                  note: `對方打開後設定新密碼，所有裝置會被登出。1 小時內有效（到 ${fmtTime(r.expires_at)}），只能使用一次。`,
                                });
                              })
                            }
                          >
                            產生重設密碼連結
                          </button>
                          {m.mfa_enabled && (
                            <button
                              className="btn ghost small danger-text"
                              disabled={busy}
                              onClick={() => {
                                if (
                                  !confirm(
                                    `確定要重設 ${m.email} 的兩步驟驗證？對方下次登入只需要密碼，之後需重新設定。`,
                                  )
                                )
                                  return;
                                void run(async () => {
                                  const r = await post<Invite & { reset_required: boolean }>(
                                    `/api/users/${m.id}/mfa-reset`,
                                  );
                                  if (r.reset_required && r.token) {
                                    setLink({
                                      title: `${m.email} 需要重設密碼`,
                                      link: linkFor(r.token),
                                      note: "這位成員的密碼少於 15 個字元，只在搭配兩步驟驗證時有效。對方已被登出，請把這個重設連結傳給他設定新密碼（1 小時內有效）。",
                                    });
                                  }
                                  await members.reload();
                                });
                              }}
                            >
                              重設兩步驟驗證
                            </button>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <h2>尚未接受的邀請</h2>
        {invites.data && invites.data.length === 0 && <p className="muted">目前沒有待接受的邀請。</p>}
        {invites.data && invites.data.length > 0 && (
          <div className="table-wrap">
            <table className="readable" data-testid="invites-table">
              <thead>
                <tr>
                  <th>電子郵件</th>
                  <th className="nowrap">角色</th>
                  <th className="nowrap">到期時間</th>
                  <th className="nowrap">操作</th>
                </tr>
              </thead>
              <tbody>
                {invites.data.map((i) => (
                  <tr key={i.id}>
                    <td>{i.email}</td>
                    <td className="nowrap">{ROLE_ZH[i.role ?? ""]}</td>
                    <td className="nowrap">{fmtTime(i.expires_at)}</td>
                    <td>
                      <button
                        className="btn ghost small danger-text"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            await del(`/api/users/invitations/${i.id}`);
                            await invites.reload();
                          })
                        }
                      >
                        撤銷
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
