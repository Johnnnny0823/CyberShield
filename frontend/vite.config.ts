import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { SECURITY_HEADERS } from "./security-headers.mjs";

// Same-origin API: the browser only ever calls /api/* on the page's own origin (HttpOnly session cookie +
// double-submit CSRF, src/lib/api.ts). In development and `vite preview` (E2E) Vite proxies /api to the
// FastAPI backend; in the container nginx does the same (docker/frontend/nginx.conf).
const API = process.env.CS_API_URL ?? "http://127.0.0.1:8000";
const proxy = { "/api": { target: API, changeOrigin: false } };

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  // Dev server: no CSP, because React Fast Refresh injects an inline preamble (the Next.js dev server also
  // relaxed its CSP with 'unsafe-eval'). Production and preview builds always send SECURITY_HEADERS.
  server: { host: "127.0.0.1", port: 3000, proxy },
  preview: { host: "127.0.0.1", port: 3000, proxy, headers: SECURITY_HEADERS },
  build: { outDir: "dist", sourcemap: false, modulePreload: { polyfill: false } },
});
