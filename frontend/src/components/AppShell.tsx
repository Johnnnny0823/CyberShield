"use client";

import { Link } from "@/lib/router";
import { usePathname, useRouter } from "@/lib/router";
import { createContext, useContext, useEffect, useState } from "react";
import { api, post } from "@/lib/api";
import { ORIGIN_ZH, ROLE_ZH } from "@/lib/labels";
import type { Me } from "@/lib/types";
import { Loading } from "./ui";

const MeContext = createContext<Me | null>(null);
export const useMe = () => useContext(MeContext);

// Simple / expert view (PRODUCT_USABILITY_REVIEW §2). Stored per browser; default: analysts get the expert view,
// everyone else the simple one. Both views read the same data. Only the Dashboard ("/") renders differently,
// so the switch is shown only there.
export type ViewMode = "simple" | "expert";
const ModeContext = createContext<{ mode: ViewMode; setMode: (m: ViewMode) => void }>({
  mode: "simple",
  setMode: () => {},
});
export const useViewMode = () => useContext(ModeContext);
export const canWrite = (me: Me | null, role: "analyst" | "admin" | "owner" = "analyst") => {
  const rank = { viewer: 0, analyst: 1, admin: 2, owner: 3 };
  return !!me && rank[me.role] >= rank[role];
};

const NAV = [
  { href: "/", label: "總覽" },
  { href: "/findings", label: "發現事項" },
  { href: "/tasks", label: "改善任務" },
  { href: "/check/message", label: "訊息 / URL 檢查" },
  { href: "/audit/skill", label: "Skill 稽核" },
  { href: "/audit/mcp", label: "MCP 稽核" },
  { href: "/scans", label: "程式碼掃描" },
  { href: "/exposure", label: "外部曝險改善" },
  { href: "/assets", label: "企業資產" },
  { href: "/events", label: "事件與關聯" },
  { href: "/knowledge", label: "事件知識庫" },
  { href: "/federation", label: "企業聯防（研究原型）" },
  { href: "/audit-log", label: "稽核紀錄", admin: true },
  { href: "/members", label: "成員與邀請", admin: true },
  { href: "/settings", label: "設定" },
  { href: "/account", label: "我的帳號" },
];
const PUBLIC_PATHS = ["/login", "/account/accept", "/setup"];

export default function AppShell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [modePref, setModePref] = useState<ViewMode | null>(null);
  useEffect(() => {
    const v = localStorage.getItem("cs_view_mode");
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (v === "simple" || v === "expert") setModePref(v);
  }, []); // mobile only; desktop always shows the nav (CSS)
  const isLogin = PUBLIC_PATHS.some((p) => path.startsWith(p));

  useEffect(() => {
    if (isLogin) return;
    api<Me>("/api/auth/me")
      .then(setMe)
      .catch(() => router.replace("/login"))
      .finally(() => setChecked(true));
  }, [isLogin, router, path]);

  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenuOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menuOpen]);

  if (isLogin) return <>{children}</>;
  const mode: ViewMode = modePref ?? (me?.role === "analyst" ? "expert" : "simple");
  const setMode = (m: ViewMode) => {
    localStorage.setItem("cs_view_mode", m);
    setModePref(m);
  };
  if (!checked || !me) return <Loading label="確認登入狀態…" />;

  const nav = NAV.filter((n) => !n.admin || canWrite(me, "admin"));
  const current = [...nav]
    .sort((a, b) => b.href.length - a.href.length)
    .find((n) => (n.href === "/" ? path === "/" : path.startsWith(n.href)));

  async function logout() {
    await post("/api/auth/logout");
    router.replace("/login");
  }

  async function switchTenant(id: string) {
    await post("/api/auth/switch-tenant", { tenant_id: id });
    // Full reload on tenant switch so no state from the previous tenant survives.
    location.href = "/";
  }

  return (
    <MeContext.Provider value={me}>
      <ModeContext.Provider value={{ mode, setMode }}>
        <div className="shell">
          <aside className="sidebar">
            <div className="brand-row">
              <div className="brand">
                <span className="logo" aria-hidden>
                  ◆
                </span>
                CyberShield AI
              </div>
              <button
                type="button"
                className="menu-toggle"
                aria-expanded={menuOpen}
                aria-controls="main-nav"
                // the name starts with the visible text (WCAG 2.5.3 label in name)
                aria-label={`${current?.label ?? "選單"}，${menuOpen ? "收合選單" : "展開選單"}`}
                onClick={() => setMenuOpen(!menuOpen)}
              >
                <span>{current?.label ?? "選單"}</span>
                <span className="menu-icon" aria-hidden>
                  {menuOpen ? "✕" : "☰"}
                </span>
              </button>
            </div>
            <nav id="main-nav" aria-label="主選單" className={menuOpen ? "open" : ""}>
              {nav.map((n) => (
                <Link
                  key={n.href}
                  href={n.href}
                  className={n === current ? "active" : ""}
                  aria-current={n === current ? "page" : undefined}
                  onClick={() => setMenuOpen(false)}
                >
                  {n.label}
                </Link>
              ))}
            </nav>
            <p className="sidebar-note">AI 僅輔助解釋與建議；處置需人工核准。本系統不保證安全、不取代資安專家。</p>
          </aside>
          <div className="main">
            <header>
              <div className="topbar">
                <div className="tenant">
                  {me.tenants.length > 1 ? (
                    <select
                      aria-label="切換企業"
                      value={me.tenant.id}
                      onChange={(e) => void switchTenant(e.target.value)}
                    >
                      {me.tenants.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.name}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <strong>{me.tenant.name}</strong>
                  )}
                  {me.tenant.data_origin !== "authorized_real" && (
                    <span className="badge origin-sim">{ORIGIN_ZH[me.tenant.data_origin]}租戶</span>
                  )}
                </div>
                <div className="user">
                  {/* Only the Dashboard has a simple view (PRODUCT_USABILITY_REVIEW §2); elsewhere the switch would do nothing. */}
                  {path === "/" && (
                    <div className="mode-switch" role="group" aria-label="顯示模式" data-testid="mode-switch">
                      <button
                        type="button"
                        className={mode === "simple" ? "active" : ""}
                        aria-pressed={mode === "simple"}
                        onClick={() => setMode("simple")}
                      >
                        簡易
                      </button>
                      <button
                        type="button"
                        className={mode === "expert" ? "active" : ""}
                        aria-pressed={mode === "expert"}
                        onClick={() => setMode("expert")}
                      >
                        專業
                      </button>
                    </div>
                  )}
                  <Link href="/account" className="user-link" title="我的帳號">
                    {me.user.display_name}（{ROLE_ZH[me.role]}）
                  </Link>
                  <button className="btn small ghost" onClick={() => void logout()}>
                    登出
                  </button>
                </div>
              </div>
              {canWrite(me, "admin") && !me.user.mfa_enabled && !path.startsWith("/account") && (
                <div className="mfa-nudge" role="note" data-testid="mfa-nudge">
                  你的帳號是管理者，但尚未啟用兩步驟驗證。<Link href="/account">現在設定（約 1 分鐘）</Link>
                </div>
              )}
            </header>
            <main className="content">{children}</main>
          </div>
        </div>
      </ModeContext.Provider>
    </MeContext.Provider>
  );
}
