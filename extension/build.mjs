// Build: esbuild bundles TypeScript + shared JSON rules into dist/ (or dist-test/ with --test).
// The only build dependency is esbuild (ADR-024: minimal supply chain). No remote code is ever loaded at runtime.
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";

const test = process.argv.includes("--test");
const out = test ? "dist-test" : "dist";
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const common = {
  bundle: true,
  target: "chrome116",
  define: { __TEST__: String(test) },
  logLevel: "warning",
  legalComments: "none",
};
await build({ ...common, entryPoints: ["src/background.ts"], outfile: `${out}/background.js`, format: "esm" });
await build({ ...common, entryPoints: ["src/popup.ts"], outfile: `${out}/popup.js`, format: "iife" });
await build({ ...common, entryPoints: ["src/options.ts"], outfile: `${out}/options.js`, format: "iife" });
await build({ ...common, entryPoints: ["src/content/privacy.ts"], outfile: `${out}/privacy.js`, format: "iife" });
cpSync("public", out, { recursive: true });

const AI_SITES = [
  "https://chatgpt.com/*",
  "https://chat.openai.com/*",
  "https://claude.ai/*",
  "https://gemini.google.com/*",
  "https://copilot.microsoft.com/*",
  "https://chat.deepseek.com/*",
];

const manifest = {
  manifest_version: 3,
  name: test ? "CyberShield（測試版）" : "CyberShield 瀏覽器防護",
  version: "0.1.0",
  description: "釣魚與詐騙網頁分析、AI 輸入敏感資料提醒。分析在本機進行。研究原型，不保證安全。",
  minimum_chrome_version: "116",
  // Least privilege (ADR-024): no host permissions by default. activeTab = only the tab the user clicked on.
  // alarms: periodic 165 intel sync. declarativeNetRequest is REQUIRED (ADR-040 revised 2026-11-30): Chrome does not
  // allow it as an optional permission, so the earlier "optional" design could never be granted in real Chrome.
  // Holding the API permission does NOT enable blocking: rules are created only after the user turns blocking on.
  // The test build MUST declare exactly the same permissions as the production build (checked by E2E), so a test
  // can never pass only because the test build was granted something production cannot get.
  permissions: ["activeTab", "scripting", "storage", "alarms", "declarativeNetRequest"],
  optional_permissions: ["management"],
  // Requested only when the user enables AI Privacy Shield. Reporting to the Dashboard needs NO host permission:
  // the API allows CORS for its write-only event endpoint (Chrome Web Store least-privilege policy also applies
  // to optional permissions, so no broad "https://*/*" pattern is declared).
  optional_host_permissions: [...AI_SITES],
  // Test build only: lets Playwright analyse local fixture pages and talk to a local mock API without a toolbar click.
  ...(test ? { host_permissions: ["http://127.0.0.1/*", "http://*.example/*"] } : {}),
  background: { service_worker: "background.js", type: "module" },
  action: { default_popup: "popup.html", default_title: "CyberShield" },
  options_page: "options.html",
  content_security_policy: { extension_pages: "script-src 'self'; object-src 'self'; base-uri 'none'" },
};
writeFileSync(`${out}/manifest.json`, JSON.stringify(manifest, null, 2));
console.log(`built ${out}/ (test=${test})`);
