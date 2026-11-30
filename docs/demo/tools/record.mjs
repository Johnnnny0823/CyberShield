// Records the CyberShield demo scenes from the REAL running system (Docker stack on 127.0.0.1:3000/8000)
// and the production extension build (extension/dist). Output goes OUTSIDE the repo (default D:/cs-scratch/demo/work).
//
//   node docs/demo/tools/record.mjs            (all scenes)
//   node docs/demo/tools/record.mjs s3 s4      (only some scenes)
//
// - Frames come from the Chrome DevTools screencast (JPEG q92, 1920x960 device pixels: viewport 1600x800 at 1.2x),
//   so nothing is drawn or generated except the overlays below.
// - Overlays added for the viewer (clearly not product UI): a mouse cursor, click ripples and outlined callouts.
// - The demo password is read from .env at run time and is never typed on camera (login happens before recording).
// - Data written to the dev database (all inside the synthetic demo tenant "示範企業 A"): one message analysis,
//   one remediation task with one ticked step, one simulated federation round, one device token (revoked at the end).
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";

const require = createRequire("D:/CyberSC/frontend/package.json");
const { chromium } = require("playwright");

const ROOT = "D:/CyberSC";
const WORK = process.env.CS_DEMO_WORK || "D:/cs-scratch/demo/work";
const WEB = "http://127.0.0.1:3000";
const API = "http://127.0.0.1:8000";
const VIEW = { width: 1600, height: 800 };
const DSF = 1.2;
const MESSAGE =
  "【帳戶異常通知】您的帳戶將於今日 23:59 停用，請立即點擊 https://secure-login-verify.example/tw 驗證身分並輸入網路銀行密碼，逾時將無法恢復。";

const env = fs.readFileSync(path.join(ROOT, ".env"), "utf8").split("\n");
const PW = (env.find((l) => l.startsWith("CS_DEMO_PASSWORD=")) || "").slice(17).replace(/\r$/, "").trim();
if (!PW) throw new Error("CS_DEMO_PASSWORD missing in .env");

const wanted = process.argv.slice(2);
const want = (s) => wanted.length === 0 || wanted.includes(s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- overlays (cursor, ripple, callout)
const OVERLAY = () => {
  const boot = () => {
    if (document.getElementById("__demo_cursor")) return;
    const c = document.createElement("div");
    c.id = "__demo_cursor";
    c.innerHTML =
      '<svg width="26" height="30" viewBox="0 0 26 30"><path d="M2 2 L2 24 L8 18.5 L12.5 28 L16.5 26.2 L12 17 L20 17 Z" fill="#fff" stroke="#111" stroke-width="2" stroke-linejoin="round"/></svg>';
    Object.assign(c.style, { position: "fixed", left: "-50px", top: "-50px", zIndex: 2147483647, pointerEvents: "none", filter: "drop-shadow(0 1px 2px rgba(0,0,0,.35))" });
    document.documentElement.appendChild(c);
    addEventListener("mousemove", (e) => { c.style.left = e.clientX - 2 + "px"; c.style.top = e.clientY - 2 + "px"; }, true);
    addEventListener("mousedown", (e) => {
      const r = document.createElement("div");
      Object.assign(r.style, { position: "fixed", left: e.clientX - 18 + "px", top: e.clientY - 18 + "px", width: "36px", height: "36px", borderRadius: "50%",
        border: "3px solid rgba(31,95,191,.85)", zIndex: 2147483646, pointerEvents: "none", transition: "transform .45s ease-out, opacity .45s ease-out" });
      document.documentElement.appendChild(r);
      requestAnimationFrame(() => { r.style.transform = "scale(1.8)"; r.style.opacity = "0"; });
      setTimeout(() => r.remove(), 600);
    }, true);
    window.__demoCallout = (x, y, w, h, label) => {
      const box = document.createElement("div");
      box.className = "__demo_callout";
      Object.assign(box.style, { position: "fixed", left: x - 6 + "px", top: y - 6 + "px", width: w + 12 + "px", height: h + 12 + "px", border: "3px solid #f0a500",
        borderRadius: "10px", boxShadow: "0 0 0 4000px rgba(15,26,51,.18)", zIndex: 2147483645, pointerEvents: "none", opacity: "0", transition: "opacity .3s" });
      if (label) {
        const t = document.createElement("div");
        t.textContent = label;
        const above = y > 60;
        Object.assign(t.style, { position: "absolute", left: "-3px", [above ? "bottom" : "top"]: "calc(100% + 6px)", background: "#f0a500", color: "#1b1300",
          font: "700 15px 'Microsoft JhengHei', sans-serif", padding: "4px 10px", borderRadius: "6px", whiteSpace: "nowrap" });
        box.appendChild(t);
      }
      document.documentElement.appendChild(box);
      requestAnimationFrame(() => (box.style.opacity = "1"));
    };
    window.__demoClear = () => document.querySelectorAll(".__demo_callout").forEach((b) => b.remove());
  };
  if (document.readyState === "loading") addEventListener("DOMContentLoaded", boot);
  else boot();
};

// ---------------------------------------------------------------- recorder
class Scene {
  constructor(name, page) {
    this.name = name;
    this.page = page;
    this.dir = path.join(WORK, "frames", name);
    fs.rmSync(this.dir, { recursive: true, force: true });
    fs.mkdirSync(this.dir, { recursive: true });
    this.frames = [];
    this.cues = [];
    this.mouse = { x: VIEW.width / 2, y: VIEW.height / 2 };
  }
  async start() {
    this.cdp = await this.page.context().newCDPSession(this.page);
    let n = 0;
    this.cdp.on("Page.screencastFrame", async (f) => {
      const file = `f${String(n++).padStart(5, "0")}.jpg`;
      fs.writeFileSync(path.join(this.dir, file), Buffer.from(f.data, "base64"));
      this.frames.push({ file, t: f.metadata.timestamp });
      try { await this.cdp.send("Page.screencastFrameAck", { sessionId: f.sessionId }); } catch {}
    });
    await this.cdp.send("Page.startScreencast", { format: "jpeg", quality: 92, maxWidth: 1920, maxHeight: 960, everyNthFrame: 1 });
    this.t0 = Date.now() / 1000;
    await this.page.mouse.move(this.mouse.x, this.mouse.y);
    await sleep(400);
  }
  now() { return Date.now() / 1000 - this.t0; }
  /** Caption cue: shown from now until the next cue (or scene end). */
  cue(text) { this.cues.push({ t: this.now(), text }); }
  async stop() {
    await sleep(300);
    this.t1 = Date.now() / 1000;
    await this.cdp.send("Page.stopScreencast");
    await sleep(300);
    const meta = { name: this.name, t0: this.t0, t1: this.t1, frames: this.frames, cues: this.cues };
    fs.writeFileSync(path.join(WORK, "frames", `${this.name}.json`), JSON.stringify(meta, null, 1));
    console.log(`[${this.name}] ${this.frames.length} frames, ${(this.t1 - this.t0).toFixed(1)} s, ${this.cues.length} cues`);
  }
  // smooth, eased cursor movement
  async moveTo(x, y, ms = 700) {
    const { x: x0, y: y0 } = this.mouse;
    const steps = Math.max(12, Math.round(ms / 16));
    for (let i = 1; i <= steps; i++) {
      const k = i / steps;
      const e = k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2;
      await this.page.mouse.move(x0 + (x - x0) * e, y0 + (y - y0) * e);
      await sleep(ms / steps);
    }
    this.mouse = { x, y };
  }
  async box(loc) {
    await loc.scrollIntoViewIfNeeded();
    const b = await loc.boundingBox();
    if (!b) throw new Error(`[${this.name}] element not visible`);
    return b;
  }
  async hover(loc, ms) {
    const b = await this.box(loc);
    await this.moveTo(b.x + Math.min(b.width / 2, 60), b.y + b.height / 2, ms);
    return b;
  }
  async click(loc, ms) {
    await this.hover(loc, ms);
    await sleep(180);
    await this.page.mouse.down();
    await sleep(70);
    await this.page.mouse.up();
    await sleep(250);
  }
  async callout(loc, label, holdMs = 0) {
    const b = await this.box(loc);
    await this.page.evaluate(([x, y, w, h, l]) => window.__demoCallout(x, y, w, h, l), [b.x, b.y, b.width, b.height, label]);
    if (holdMs) await sleep(holdMs);
  }
  async clear() { await this.page.evaluate(() => window.__demoClear && window.__demoClear()); await sleep(250); }
  async scrollTo(loc, offset = 120, ms = 900) {
    const y = await loc.evaluate((el) => el.getBoundingClientRect().top + window.scrollY);
    await this.scrollBy(y - offset - (await this.page.evaluate(() => window.scrollY)), ms);
  }
  async scrollBy(dy, ms = 900) {
    const y0 = await this.page.evaluate(() => window.scrollY);
    const steps = Math.max(15, Math.round(ms / 16));
    for (let i = 1; i <= steps; i++) {
      const k = i / steps;
      const e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
      await this.page.evaluate((y) => window.scrollTo(0, y), y0 + dy * e);
      await sleep(ms / steps);
    }
  }
  async type(loc, text, cps = 28) {
    await this.click(loc);
    for (const ch of text) {
      await this.page.keyboard.insertText(ch);
      await sleep(1000 / cps);
    }
  }
}

async function settle(page, ms = 600) {
  await page.waitForLoadState("networkidle").catch(() => {});
  await sleep(ms);
}

// ---------------------------------------------------------------- web scenes
async function webScenes(browser) {
  const ctx = await browser.newContext({ viewport: VIEW, deviceScaleFactor: DSF, locale: "zh-TW", colorScheme: "light" });
  await ctx.addInitScript(OVERLAY);
  const page = await ctx.newPage();
  // login off camera
  await page.goto(WEB + "/login");
  await page.getByLabel("電子郵件").fill("owner@demo-a.test");
  await page.getByLabel("密碼").fill(PW);
  await page.getByRole("button", { name: "登入" }).click();
  await page.getByRole("heading", { name: "資安總覽" }).waitFor({ timeout: 15000 });
  await page.evaluate(() => localStorage.setItem("cs_view_mode", "simple"));
  const state = {};

  if (want("s2")) {
    await page.goto(WEB + "/");
    await settle(page);
    const s = new Scene("s2-dashboard", page);
    await s.start();
    s.cue("簡易模式：每類風險說清楚——為什麼重要、該怎麼做、怎麼確認改善");
    await s.callout(page.locator(".card").first(), "目前待處理的風險與改善進度", 2600);
    await s.clear();
    await s.callout(page.locator("h3", { hasText: "為什麼重要" }).first().locator(".."), "白話說明，不需要資安背景", 0);
    await s.hover(page.locator("h3", { hasText: "怎麼確認改善成功" }).first(), 900);
    await sleep(2600);
    await s.clear();
    s.cue("專業模式：規則代碼、證據強度與排序理由，給 IT 人員或顧問");
    await s.click(page.getByRole("button", { name: "專業", exact: true }));
    await settle(page, 1200);
    await s.scrollBy(260, 1200);
    await sleep(3200);
    await s.scrollBy(-260, 800);
    s.cue("畫面中的公司與資料都是合成示範資料，不是真實企業");
    await s.callout(page.locator(".badge", { hasText: "示範資料租戶" }).first(), "示範資料（合成）", 3200);
    await s.clear();
    await s.click(page.getByRole("button", { name: "簡易", exact: true }), 600);
    await sleep(800);
    await s.stop();
  }

  if (want("s3")) {
    await page.goto(WEB + "/check/message");
    await settle(page);
    const s = new Scene("s3-message", page);
    await s.start();
    s.cue("訊息／URL 檢查：貼上可疑訊息（專案自寫的合成釣魚訊息）");
    await s.type(page.locator("#msg"), MESSAGE, 30);
    await sleep(600);
    s.cue("靜態分析：不連線、不展開網址、不開啟連結");
    await s.click(page.getByRole("button", { name: "開始分析" }));
    const result = page.getByTestId("analysis-result");
    await result.waitFor({ timeout: 20000 });
    await settle(page, 600);
    await s.scrollTo(result, 90, 1000);
    await sleep(800);
    s.cue("每個發現都附證據與規則代碼；未命中不代表安全");
    await s.callout(result.getByTestId("finding-row").first(), "發現事項＋規則代碼", 3600);
    await s.clear();
    await s.scrollBy(320, 1200);
    await sleep(3500);
    state.findingHref = await result.locator("a[href^='/findings/']").first().getAttribute("href");
    await s.stop();
  }

  if (want("s3b")) {
    await page.goto(WEB + "/scans");
    await settle(page);
    const s = new Scene("s3b-scanners", page);
    await s.start();
    s.cue("程式碼掃描只限已授權資產，整合 Semgrep、Gitleaks、OSV、Trivy");
    await s.callout(page.locator("h2", { hasText: "掃描工具狀態" }).locator(".."), "工具實際狀態，不可用時明確標示", 3800);
    await s.clear();
    await page.goto(WEB + "/audit/skill");
    await settle(page, 400);
    s.cue("Skill 與 MCP 稽核：靜態檢查危險指令、過大權限與可疑連線");
    await s.callout(page.locator("#skill-text"), "貼上或上傳 Skill 內容（只做靜態分析，不執行）", 3300);
    await s.clear();
    await page.goto(WEB + "/audit/mcp");
    await settle(page, 400);
    await s.callout(page.locator("#mcp-config"), "MCP 設定與工具描述", 2800);
    await s.clear();
    await s.stop();
  }

  if (want("s4")) {
    if (!state.findingHref) {
      // standalone run: pick an open phishing finding without a task
      await page.goto(WEB + "/findings");
      await settle(page);
      state.findingHref = await page.locator("a[href^='/findings/']").first().getAttribute("href");
    }
    await page.goto(WEB + state.findingHref);
    await settle(page);
    const s = new Scene("s4-finding", page);
    await s.start();
    s.cue("發現事項明細：嚴重度、證據信心與優先等級（P1–P5）");
    await sleep(2600);
    await s.scrollTo(page.getByTestId("rank-reasons"), 150, 1100);
    s.cue("排序理由逐條列出：嚴重度、證據信心、資產重要性");
    await s.callout(page.getByTestId("rank-reasons"), "排序理由（可檢查）", 3600);
    await s.clear();
    await s.scrollTo(page.getByTestId("evidence").first(), 150, 1100);
    s.cue("證據區分觀測事實與推論，方便人工判斷");
    await s.callout(page.getByTestId("evidence").first(), "證據", 3200);
    await s.clear();
    await s.scrollTo(page.locator("h2", { hasText: "應變建議（引用已查證來源）" }), 110, 1200);
    s.cue("建議只引用已查證的官方原文（如 NIST、CISA），查無來源就標示無法確認");
    await s.callout(page.locator("h2", { hasText: "應變建議（引用已查證來源）" }).locator(".."), "引用式建議，附來源", 4200);
    await s.clear();
    await s.stop();
  }

  if (want("s5")) {
    if (!state.findingHref) throw new Error("s5 needs s3/s4 in the same run");
    await page.goto(WEB + state.findingHref);
    await settle(page);
    const s = new Scene("s5-task", page);
    await s.start();
    const create = page.getByRole("button", { name: "建立改善任務" });
    await s.scrollTo(create, 360, 1100);
    s.cue("建立改善任務：優先等級沿用發現事項（v0.1.3 修正）");
    await s.click(create);
    const card = page.getByTestId("remediation");
    await card.getByTestId("task-status").waitFor({ timeout: 10000 });
    await settle(page, 500);
    await s.scrollTo(card, 90, 900);
    await s.callout(card.locator(".section-head"), "任務狀態與優先等級", 3000);
    await s.clear();
    s.cue("勾選步驟只記錄進度，不會變成「已修補」");
    const box = card.locator("input[type=checkbox]").first();
    await s.click(box);
    await sleep(900);
    await s.callout(card.getByTestId("task-status"), "狀態沒有改變", 2200);
    await s.clear();
    await s.callout(card.locator("p.hint", { hasText: "勾選步驟只是幫你記錄進度" }), "", 1600);
    await s.clear();
    s.cue("完成條件：重新掃描通過，或由另一位管理者確認");
    await s.callout(card.locator("p.callout"), "怎麼確認改善成功", 3800);
    await s.clear();
    await page.goto(WEB + "/tasks");
    await settle(page, 400);
    await s.click(page.getByRole("button", { name: "所有未結案" }), 600);
    await settle(page, 600);
    s.cue("改善任務頁：依優先等級列出未結案任務");
    await s.callout(page.getByTestId("tasks-table"), "", 3200);
    await s.clear();
    await s.stop();
  }

  if (want("s7")) {
    await page.goto(WEB + "/knowledge");
    await settle(page);
    const s = new Scene("s7-intel-federation", page);
    await s.start();
    s.cue("Incident Intelligence：臺灣公開資安事件時間軸（第三方彙整、未逐筆查證）");
    await s.scrollTo(page.locator("h2", { hasText: "臺灣資安事件時間軸" }), 90, 1400);
    await sleep(3400);
    await page.goto(WEB + "/federation");
    await settle(page, 500);
    s.cue("企業聯防：只交換統計的加法秘密分享份額，只重建跨企業總計");
    await s.callout(page.locator(".callout, [class*=callout], div", { hasText: "研究原型（模擬）" }).last(), "Experimental・單機模擬", 3600);
    await s.clear();
    s.cue("Experimental：同一主機上的模擬實驗，非真實跨企業部署，無差分隱私");
    await s.click(page.getByRole("button", { name: "開始一輪（模擬）" }));
    await settle(page, 1500);
    await s.scrollBy(380, 1300);
    await sleep(3800);
    await s.stop();
  }
  await ctx.close();
}

// ---------------------------------------------------------------- extension scene (production dist)
async function extensionScene() {
  const ext = path.join(ROOT, "extension/dist");
  const manifest = JSON.parse(fs.readFileSync(path.join(ext, "manifest.json"), "utf8"));
  // production build only: `node build.mjs` writes dist/ (name "CyberShield 瀏覽器防護", no extra host permissions);
  // the test build goes to dist-test/ and is named "CyberShield（測試版）".
  if (manifest.name !== "CyberShield 瀏覽器防護" || manifest.host_permissions)
    throw new Error("extension/dist is not the production build; run `npm run build` in extension/");
  console.log(`extension ${manifest.name} ${manifest.version} (production dist)`);

  // device pairing code from the Dashboard API (synthetic tenant), revoked after recording
  const browser = await chromium.launch();
  const api = await browser.newContext();
  const lp = await api.newPage();
  await lp.goto(WEB + "/login");
  await lp.getByLabel("電子郵件").fill("owner@demo-a.test");
  await lp.getByLabel("密碼").fill(PW);
  await lp.getByRole("button", { name: "登入" }).click();
  await lp.getByRole("heading", { name: "資安總覽" }).waitFor({ timeout: 15000 });
  const csrf = (await api.cookies()).find((c) => c.name === "cs_csrf")?.value;
  const pr = await api.request.post(WEB + "/api/device-tokens/pairing-code", { data: { name: "影片錄製用（可撤銷）", days: 1 }, headers: { "x-csrf-token": csrf } });
  if (!pr.ok()) throw new Error("pairing-code failed " + pr.status());
  const { code } = await pr.json();

  const profile = path.join(WORK, "ext-profile");
  fs.rmSync(profile, { recursive: true, force: true });
  const ectx = await chromium.launchPersistentContext(profile, {
    channel: "chromium", headless: true, viewport: VIEW, deviceScaleFactor: DSF, locale: "zh-TW",
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  });
  await ectx.addInitScript(OVERLAY);
  let [sw] = ectx.serviceWorkers();
  if (!sw) sw = await ectx.waitForEvent("serviceworker", { timeout: 15000 });
  const id = new URL(sw.url()).host;
  const page = await ectx.newPage();
  page.on("dialog", (d) => d.accept()); // the blocking-consent confirm() dialog: accepted like a user would
  await page.goto(`chrome-extension://${id}/options.html`);
  await settle(page, 500);
  // pair off camera (the one-time code never appears in the recording)
  await page.locator("#apiBase").fill(API);
  await page.locator("#dashboardBase").fill(WEB);
  await page.locator("#pairCode").fill(code);
  await page.locator("#pair").click();
  await page.locator("#pair-msg", { hasText: "已連線" }).waitFor({ timeout: 15000 });
  await page.reload();
  await settle(page, 600);

  const s = new Scene("s6-extension", page);
  await s.start();
  s.cue("Chrome 擴充功能（正式版 dist）：各模組由使用者逐項啟用");
  await s.callout(page.locator("label", { hasText: "AI Privacy Shield：在 AI 網站輸入時偵測金鑰與個資" }), "Privacy Shield：在本機偵測金鑰與個資", 3400);
  await s.clear();
  await s.scrollTo(page.locator("#intel-sync"), 260, 1100);
  s.cue("165 涉詐網域：下載警政署公開清單，比對在瀏覽器內完成");
  await s.click(page.locator("#intel-sync"));
  await page.locator("#intel-msg").filter({ hasText: /同步|最新/ }).waitFor({ timeout: 30000 });
  await sleep(500);
  await s.callout(page.locator("#intel-msg"), "情資同步結果", 2600);
  await s.clear();
  s.cue("自動封鎖預設關閉；勾選並同意後才建立 DNR 封鎖規則");
  await s.click(page.locator("#intelBlock"));
  await s.click(page.locator("#save"));
  await sleep(1500);
  const rules = await sw.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).length);
  s.cue(`已建立 ${rules} 條封鎖規則（讀自 Chrome DNR）；取消勾選即移除`);
  await s.callout(page.locator("#saved"), "", 2600);
  await s.clear();
  await s.stop();

  // popup, rendered at its own size and composited later
  const pop = await ectx.newPage();
  await pop.setViewportSize({ width: 380, height: 600 });
  await pop.goto(`chrome-extension://${id}/popup.html`);
  await settle(pop, 900);
  const sp = new Scene("s6b-popup", pop);
  sp.mouse = { x: 190, y: 300 };
  await sp.start();
  sp.cue("popup：已啟用模組、165 清單狀態與 Privacy Shield 範圍");
  await sp.callout(pop.locator("h3", { hasText: "已知涉詐網站" }).locator(".."), "", 3200);
  await sp.clear();
  await sp.callout(pop.locator("h3", { hasText: "AI Privacy Shield" }).locator(".."), "", 3200);
  await sp.clear();
  await sp.stop();

  // turn blocking back off in the throwaway profile, then revoke the recording device token
  await page.locator("#intelBlock").uncheck();
  await page.locator("#save").click();
  await sleep(800);
  await ectx.close();
  const toks = await (await api.request.get(WEB + "/api/device-tokens")).json();
  for (const t of toks.filter((t) => t.name === "影片錄製用（可撤銷）" && !t.revoked))
    await api.request.delete(`${WEB}/api/device-tokens/${t.id}`, { headers: { "x-csrf-token": csrf } });
  console.log(`revoked ${toks.filter((t) => t.name === "影片錄製用（可撤銷）").length} recording device token(s)`);
  await browser.close();
}

fs.mkdirSync(path.join(WORK, "frames"), { recursive: true });
const browser = await chromium.launch();
if (["s2", "s3", "s3b", "s4", "s5", "s7"].some(want)) await webScenes(browser);
await browser.close();
if (want("s6")) await extensionScene();
console.log("done");
