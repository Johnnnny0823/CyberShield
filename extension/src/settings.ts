import type { CustomRule } from "./lib/privacy";

declare const __TEST__: boolean;

export interface Settings {
  modules: {
    scamlens: boolean;
    privacy_shield: boolean;
    web_agent_shield: boolean;
    supply_chain: boolean;
    extension_guardian: boolean;
  };
  apiBase: string; // e.g. http://127.0.0.1:8000 — the user grants host permission for it explicitly
  deviceToken: string; // write-only token (browser:report); stored in chrome.storage.local (not encrypted)
  dashboardBase: string; // e.g. http://127.0.0.1:3000, for "send to Scanner"
  autoReport: boolean; // privacy events: report counts automatically
  customRules: CustomRule[];
  intelBlock: boolean; // opt-in: block known 165 fraud domains with declarativeNetRequest (ADR-040)
}

export const DEFAULT_SETTINGS: Settings = {
  modules: {
    scamlens: true,
    privacy_shield: false,
    web_agent_shield: false,
    supply_chain: true,
    extension_guardian: false,
  },
  apiBase: "",
  deviceToken: "",
  dashboardBase: "",
  autoReport: false,
  customRules: [],
  intelBlock: false,
};

/** AI chat sites where Privacy Shield runs, after the user grants this optional host permission. */
const PROD_AI_SITES = [
  "https://chatgpt.com/*",
  "https://chat.openai.com/*",
  "https://claude.ai/*",
  "https://gemini.google.com/*",
  "https://copilot.microsoft.com/*",
  "https://chat.deepseek.com/*",
];

/** AI chat sites where Privacy Shield runs, after the user grants this optional host permission.
 * The test build replaces them with a local fake AI page (documented in BROWSER_EXTENSION.md). */
export const AI_SITES: string[] = typeof __TEST__ !== "undefined" && __TEST__ ? ["http://127.0.0.1/*"] : PROD_AI_SITES;
