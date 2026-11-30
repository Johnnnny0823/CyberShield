// Render docs/demo/without-vs-with.png: everyday SME security work without vs with CyberShield AI.
// Left column = common situations (illustrative, not measured). Right column = what v0.1.3-alpha actually does,
// as documented in README (Key Features / 功能狀態). No numbers or outcomes are claimed.
//   node docs/demo/tools/without_vs_with.mjs
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const require = createRequire(path.join(ROOT, "frontend/package.json"));
const { chromium } = require("playwright");


const ROWS = [
  {
    topic: "可疑訊息與網址",
    without: "員工收到「帳號異常，請立即點擊連結」的郵件或 LINE 訊息，只能憑感覺判斷，或轉給比較懂電腦的同事。",
    with: "貼上訊息即可檢查：繁中／英文詐騙規則、仿冒網域、165 涉詐網域比對，並用白話說明命中原因。沒有命中時也會提醒「未偵測到不代表安全」。",
  },
  {
    topic: "整體狀況",
    without: "老闆問「我們現在的資安狀況如何？」沒有人說得清楚，風險散在不同人的信箱與工具裡。",
    with: "資安總覽依證據與資產脈絡排序待處理風險，並標示哪些是示範或合成資料。證據不足時顯示「待確認」，不會顯示「安全」。",
  },
  {
    topic: "AI 工具、程式碼與套件",
    without: "團隊導入 AI Skill、MCP 外掛與開源套件，沒有人檢查是否有提示注入、金鑰外洩或已知漏洞。",
    with: "稽核 Skill 與 MCP 設定；授權範圍內的原始碼，在不能連外的容器中以 Semgrep、Gitleaks 等工具掃描。",
  },
  {
    topic: "看懂結果、決定先做什麼",
    without: "掃描工具輸出一長串英文警告，看不出哪一項最急、為什麼。",
    with: "每個發現事項都附證據（來源、工具版本、SHA-256），依資產脈絡排序並列出排序理由。",
  },
  {
    topic: "該怎麼處理",
    without: "上網搜尋或照論壇建議操作，不確定來源是否可信。",
    with: "應變建議只引用已查證的官方原文（法規、NIST、CISA 等），並列出臺灣同類公開事件；查不到可靠來源時直接說明無法確認。",
  },
  {
    topic: "真的修好了嗎",
    without: "口頭說一聲「改好了」就結案；同樣的問題再出現，也沒有人發現。",
    with: "改善任務有負責人、步驟與期限；必須重新掃描或由第二人確認才能完成。接受的風險會到期，問題再出現時任務自動重開。",
  },
  {
    topic: "員工的瀏覽器",
    without: "員工可能把客戶個資或 API 金鑰貼進 AI 聊天網站，也可能點開已知的詐騙網站。",
    with: "瀏覽器擴充功能在本機提醒並遮罩貼進 AI 網站的敏感資料；在擴充功能設定中啟用後，可自動封鎖 165 清單上已知的涉詐網域。",
  },
  {
    topic: "事後說明",
    without: "誰在什麼時候做了什麼決定，沒有紀錄，事後很難交代。",
    with: "以雜湊鏈稽核紀錄保存操作與決策，搭配角色權限與企業資料隔離。",
  },
];

const css = `
*{box-sizing:border-box;margin:0}
body{font-family:"Microsoft JhengHei","Noto Sans TC",sans-serif;background:#f3f5f9;color:#0f1a33;width:1560px;padding:40px 44px 36px}
h1{font-size:38px;letter-spacing:.5px}
.sub{color:#5b6676;font-size:19px;margin:10px 0 26px}
.grid{display:grid;grid-template-columns:240px 1fr 1fr;gap:0 18px}
.head{font-size:24px;font-weight:700;color:#fff;padding:14px 22px;border-radius:12px 12px 0 0}
.h-no{background:#7a8494}.h-yes{background:#1d4fd7}
.topic{font-size:20px;font-weight:700;padding:22px 4px;border-top:1px solid #dbe1ea;color:#1d2b4f}
.cell{background:#fff;padding:20px 22px;border-top:1px solid #e4e8ef;font-size:18.5px;line-height:1.65}
.no{color:#4d5868;background:#fafbfc}
.no::before{content:"✕";color:#a03b2f;font-weight:700;margin-right:10px}
.yes::before{content:"✓";color:#1e8449;font-weight:700;margin-right:10px}
.last{border-radius:0 0 12px 12px}
.foot{margin-top:24px;font-size:16px;color:#5b6676;line-height:1.7;border-top:1px solid #dbe1ea;padding-top:16px}
`;

const body = ROWS.map((r, i) => {
  const last = i === ROWS.length - 1 ? " last" : "";
  return `<div class="topic">${r.topic}</div>
  <div class="cell no${last}">${r.without}</div>
  <div class="cell yes${last}">${r.with}</div>`;
}).join("\n");

const html = `<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><style>${css}</style><body>
<h1>沒有 CyberShield AI vs 有 CyberShield AI</h1>
<p class="sub">中小企業沒有專職資安人員時的日常資安工作，兩種做法的對照</p>
<div class="grid">
  <div></div><div class="head h-no">沒有 CyberShield AI（常見情境）</div><div class="head h-yes">有 CyberShield AI（v0.1.3-alpha 已實作）</div>
  ${body}
</div>
<p class="foot">左欄是中小企業常見情境的示意，不是調查或量測結果。右欄是 v0.1.3-alpha 已實作的功能（見 README「功能狀態」），實際畫面見 README「畫面預覽」與展示影片。<br>
CyberShield AI 是研究原型：用來降低日常資安維運負擔，不保證安全，也不取代資安專家或 24 小時監控；尚未做真人使用者測試。限制見 README「已知限制」。</p>
</body></html>`;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1560, height: 900 }, deviceScaleFactor: 1.25 });
// setContent pages cannot load file:// images, so render from a scratch file outside the repo.
const work = process.env.CS_DEMO_WORK || "D:/cs-scratch/demo/work";
fs.mkdirSync(work, { recursive: true });
const htmlPath = path.join(work, "without-vs-with.html");
fs.writeFileSync(htmlPath, html);
await page.goto(pathToFileURL(htmlPath).href, { waitUntil: "load" });
const out = path.join(ROOT, "docs/demo/without-vs-with.png");
await page.screenshot({ path: out, fullPage: true });
await browser.close();
console.log(out);
