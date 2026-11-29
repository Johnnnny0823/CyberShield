"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useState } from "react";
import { api, post } from "@/lib/api";
import { ORIGIN_ZH, ROLE_ZH } from "@/lib/labels";
import type { Me } from "@/lib/types";
import { Loading } from "./ui";

const MeContext = createContext<Me | null>(null);
export const useMe = () => useContext(MeContext);
export const canWrite = (me: Me | null, role: "analyst" | "admin" | "owner" = "analyst") => {
  const rank = { viewer: 0, analyst: 1, admin: 2, owner: 3 };
  return !!me && rank[me.role] >= rank[role];
};

const NAV = [
  { href: "/", label: "總覽" },
  { href: "/findings", label: "發現事項" },
  { href: "/check/message", label: "訊息 / URL 檢查" },
  { href: "/audit/skill", label: "Skill 稽核" },
  { href: "/audit/mcp", label: "MCP 稽核" },
  { href: "/scans", label: "程式碼掃描" },
  { href: "/assets", label: "企業資產" },
  { href: "/events", label: "事件與關聯" },
  { href: "/knowledge", label: "事件知識庫" },
  { href: "/federation", label: "企業聯防（研究原型）" },
  { href: "/audit-log", label: "稽核紀錄" },
  { href: "/settings", label: "設定" },
];

export default function AppShell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false); // mobile only; desktop always shows the nav (CSS)
  const isLogin = path.startsWith("/login");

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
  if (!checked || !me) return <Loading label="確認登入狀態…" />;

  const current = NAV.find((n) => (n.href === "/" ? path === "/" : path.startsWith(n.href)));

  async function logout() {
    await post("/api/auth/logout");
    router.replace("/login");
  }

  async function switchTenant(id: string) {
    await post("/api/auth/switch-tenant", { tenant_id: id });
    // Full reload on tenant switch so no state from the previous tenant survives.
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination
    location.href = "/";
  }

  return (
    <MeContext.Provider value={me}>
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
              aria-label={menuOpen ? "收合選單" : "展開選單"}
              onClick={() => setMenuOpen(!menuOpen)}
            >
              <span>{current?.label ?? "選單"}</span>
              <span className="menu-icon" aria-hidden>
                {menuOpen ? "✕" : "☰"}
              </span>
            </button>
          </div>
          <nav id="main-nav" aria-label="主選單" className={menuOpen ? "open" : ""}>
            {NAV.map((n) => (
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
              <span>
                {me.user.display_name}（{ROLE_ZH[me.role]}）
              </span>
              <button className="btn small ghost" onClick={() => void logout()}>
                登出
              </button>
            </div>
          </div>
          <main className="content">{children}</main>
        </div>
      </div>
    </MeContext.Provider>
  );
}
