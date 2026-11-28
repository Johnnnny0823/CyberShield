import type { Metadata } from "next";
import AppShell from "@/components/AppShell";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberShield AI — 中小企業資安風險管理",
  description: "主動式資安風險感知、證據導向決策與隱私保護聯防研究原型",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="zh-Hant-TW">
      <body>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
