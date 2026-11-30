// Builds the demo video from the frames recorded by record.mjs plus static cards and the architecture diagrams.
//   node docs/demo/tools/build.mjs
// Needs an ffmpeg with libx264 + libass (env CS_FFMPEG, default D:/cs-scratch/demo/tools/ffmpeg.exe).
// Outputs (WORK = D:/cs-scratch/demo/work):
//   WORK/out/cybershield-demo-master.mp4   high-quality master (CRF 12, kept outside the repo)
//   WORK/out/cybershield-demo.mp4          release file (CRF 20)
//   docs/demo/demo-cover.png, docs/demo/demo-preview.gif, docs/demo/subtitles.srt
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const require = createRequire("D:/CyberSC/frontend/package.json");
const { chromium } = require("playwright");
const ROOT = "D:/CyberSC";
const WORK = process.env.CS_DEMO_WORK || "D:/cs-scratch/demo/work";
const FF = process.env.CS_FFMPEG || "D:/cs-scratch/demo/tools/ffmpeg.exe";
const OUT = path.join(WORK, "out");
const SEG = path.join(WORK, "seg");
const DEMO = path.join(ROOT, "docs/demo");
for (const d of [OUT, SEG, path.join(WORK, "cards")]) fs.mkdirSync(d, { recursive: true });
const FPS = 30;
const VERSION = "v0.1.3-alpha";
const BAR = 120; // caption bar under the 1920x960 picture
const HOLD = 1.5; // longest static hold kept from a recording (seconds)

const ff = (args) => execFileSync(FF, ["-hide_banner", "-loglevel", "error", "-y", ...args], { stdio: "inherit" });
const probe = (f) => {
  const r = execFileSync(FF, ["-hide_banner", "-i", f], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).toString();
  return r;
};

// ------------------------------------------------------------------ cards (HTML -> PNG)
const FONT = "'Microsoft JhengHei','Noto Sans TC',sans-serif";
const css = `*{box-sizing:border-box;margin:0}body{width:1920px;height:1080px;font-family:${FONT};background:#0f1a33;color:#fff;overflow:hidden}
.tag{display:inline-block;padding:6px 16px;border-radius:999px;font-size:26px;font-weight:700}
.impl{background:#1e8449}.exp{background:#b9770e}.plan{background:#1f5fbf}.fut{background:#6c3483}`;
const CARDS = {
  title: `<div style="height:100%;display:flex;flex-direction:column;justify-content:center;padding:0 160px;background:linear-gradient(135deg,#0f1a33 0%,#16284f 100%)">
    <div style="font-size:44px;color:#7fb2ff;font-weight:700;letter-spacing:2px">◆</div>
    <div style="font-size:120px;font-weight:800;letter-spacing:1px;margin-top:8px">CyberShield AI</div>
    <div style="font-size:52px;margin-top:28px;color:#dfe8f7">給沒有資安人員的中小企業的資安風險管理研究原型</div>
    <div style="font-size:38px;margin-top:40px;color:#9fb3d6">證據 → 排序 → 處置 → 驗證</div>
    <div style="margin-top:70px;display:flex;gap:18px;align-items:center">
      <span class="tag plan">${VERSION}</span><span class="tag" style="background:#2c3e66">Research Prototype</span>
      <span style="font-size:28px;color:#9fb3d6">研究原型・非商業產品・畫面皆為合成示範資料</span></div></div>`,
  manual: `<div style="height:100%;padding:110px 160px;background:#0f1a33">
    <div style="font-size:30px;color:#f0a500;font-weight:700">誠實說明</div>
    <div style="font-size:56px;font-weight:800;margin-top:14px">以下功能需在真實 Chrome 中操作，本片未錄製</div>
    <div style="font-size:32px;color:#c9d6ee;margin-top:26px;line-height:1.6">這些畫面需要使用者點擊擴充功能圖示或授權網站權限，自動化工具無法忠實重現，<br>因此不以模擬畫面代替：</div>
    <ul style="font-size:36px;line-height:1.9;margin-top:24px;padding-left:44px">
      <li>AI Privacy Shield：在 AI 網站輸入金鑰或個資時的即時提醒與遮罩</li>
      <li>ScamLens：分析目前開啟的網頁</li>
      <li>裝置綁定後的 Privacy Shield 事件回報（只送類別與次數）</li></ul>
    <div style="font-size:30px;color:#9fb3d6;margin-top:34px">${VERSION} 發布前已由專案擁有者在真實 Chrome 以正式版 dist 手動驗收（docs/RELEASE_ACCEPTANCE_v0.1.3-alpha.md）。</div></div>`,
  future: `<div style="height:100%;padding:90px 150px;background:#0f1a33">
    <div style="font-size:60px;font-weight:800">目前能力與未來研究方向</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:34px 60px;margin-top:50px;font-size:31px;line-height:1.55">
      <div><span class="tag impl">Implemented</span><ul style="margin-top:14px;padding-left:34px"><li>證據導向的風險排序與白話說明</li><li>改善任務＋重新掃描／第二人確認</li><li>165 已知涉詐網域瀏覽器內封鎖（選用）</li><li>Privacy Shield 本機偵測</li></ul></div>
      <div><span class="tag exp">Experimental</span><ul style="margin-top:14px;padding-left:34px"><li>隱私保護企業聯防（單機模擬，無差分隱私）</li><li>網址啟發式：開發集召回僅 0.10%（負面結果）</li></ul></div>
      <div><span class="tag plan">Planned</span><ul style="margin-top:14px;padding-left:34px"><li>情資數位簽章（目前只有 SHA-256 完整性檢查）</li><li>HTTPS／mTLS 部署</li><li>全站簡易／專業雙模式</li></ul></div>
      <div><span class="tag fut">Future Research</span><ul style="margin-top:14px;padding-left:34px"><li>未知釣魚網站偵測（RDAP／DNS／TLS、視覺仿冒）</li><li>中小企業 Usable Security 使用者研究</li></ul></div>
    </div></div>`,
  end: `<div style="height:100%;display:flex;flex-direction:column;justify-content:center;align-items:center;text-align:center;background:linear-gradient(135deg,#0f1a33 0%,#16284f 100%)">
    <div style="font-size:96px;font-weight:800">◆ CyberShield AI</div>
    <div style="font-size:40px;margin-top:22px;color:#dfe8f7">Research Prototype ${VERSION}</div>
    <div style="font-size:44px;margin-top:56px;color:#7fb2ff;font-weight:700">github.com/Johnnnny0823/CyberShield</div>
    <div style="font-size:30px;margin-top:56px;color:#9fb3d6;line-height:1.7">已知限制與負面結果都公開在 README<br>本系統不保證安全，也不取代資安專家</div></div>`,
};

async function renderCards() {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1920, height: 1080 } });
  for (const [k, html] of Object.entries(CARDS)) {
    await p.setContent(`<!doctype html><html lang="zh-Hant-TW"><head><meta charset="utf-8"><style>${css}</style></head><body>${html}</body></html>`);
    await p.waitForTimeout(150);
    await p.screenshot({ path: path.join(WORK, "cards", `${k}.png`) });
  }
  await b.close();
}

// ------------------------------------------------------------------ segments
// Every segment is 1920x1080 @30fps, yuv420p, encoded near-lossless; captions are added once on the final timeline.
const ENC = ["-c:v", "libx264", "-preset", "medium", "-crf", "12", "-pix_fmt", "yuv420p", "-r", String(FPS)];
const segments = []; // {file, dur, cues:[{t,text}]}

function stillCard(name, dur, cues = [], fade = true) {
  const out = path.join(SEG, `${name}.mp4`);
  const vf = [`scale=1920:1080`, fade ? `fade=t=in:st=0:d=0.4,fade=t=out:st=${dur - 0.4}:d=0.4` : null].filter(Boolean).join(",");
  ff(["-loop", "1", "-t", String(dur), "-i", path.join(WORK, "cards", `${name}.png`), "-vf", vf, ...ENC, out]);
  segments.push({ file: out, dur, cues });
}

function diagram(name, png, dur, cues) {
  // slow zoom (1.00 -> 1.06) of the 3840x2160 diagram into the 1920x960 picture area, white margins, caption bar below
  const out = path.join(SEG, `${name}.mp4`);
  const n = Math.round(dur * FPS);
  const vf = [
    `scale=3840:2160,zoompan=z='1+0.06*on/${n}':d=${n}:x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':s=1706x960:fps=${FPS}`,
    `pad=1920:1080:107:0:color=0x0f1a33`,
    `fade=t=in:st=0:d=0.4,fade=t=out:st=${dur - 0.4}:d=0.4`,
  ].join(",");
  ff(["-i", png, "-vf", vf, "-frames:v", String(n), ...ENC, out]);
  segments.push({ file: out, dur, cues });
}

function recorded(name, { trimEnd = 0, popup = false } = {}) {
  const meta = JSON.parse(fs.readFileSync(path.join(WORK, "frames", `${name}.json`), "utf8"));
  const dir = path.join(WORK, "frames", name);
  const fr = meta.frames;
  const start = fr[0].t;
  const end = meta.t1 - trimEnd;
  // Shorten long static holds (nothing changed on screen) to HOLD seconds, but never below the reading time
  // a caption needs (about 8 CJK characters per second, at least 2.5 s). Cue times are remapped accordingly.
  const raw = fr.map((f, i) => ({ f, t: f.t, d: Math.max(0.001, (i + 1 < fr.length ? fr[i + 1].t : end) - f.t) }));
  const cueAbs = meta.cues.map((c) => ({ ...c, abs: meta.t0 + c.t }));
  const windowOf = (t) => { let w = -1; cueAbs.forEach((c, i) => { if (c.abs <= t + 1e-6) w = i; }); return w; };
  const need = cueAbs.map((c) => Math.max(2.5, [...c.text].length / 8) + 0.4);
  const caps = cueAbs.map(() => HOLD);
  const warp = () => raw.map((r) => Math.min(r.d, windowOf(r.t) >= 0 ? caps[windowOf(r.t)] : HOLD));
  let ds = warp();
  for (let iter = 0; iter < 40; iter++) {
    const len = cueAbs.map(() => 0);
    raw.forEach((r, i) => { const w = windowOf(r.t); if (w >= 0) len[w] += ds[i]; });
    let changed = false;
    len.forEach((l, w) => { if (l < need[w] && caps[w] < 30) { caps[w] += 0.5; changed = true; } });
    if (!changed) break;
    ds = warp();
  }
  const newT = []; // new start time of each frame, relative to segment start
  let acc = 0;
  for (const d of ds) { newT.push(acc); acc += d; }
  const mapT = (abs) => { // original absolute time -> new segment time
    let i = 0;
    while (i + 1 < raw.length && raw[i + 1].t <= abs) i++;
    if (abs < raw[0].t) return 0;
    return newT[i] + Math.min(abs - raw[i].t, ds[i]);
  };
  let list = "ffconcat version 1.0\n";
  raw.forEach((r, i) => { list += `file '${path.join(dir, r.f.file).replace(/\\/g, "/")}'\nduration ${ds[i].toFixed(4)}\n`; });
  list += `file '${path.join(dir, fr[fr.length - 1].file).replace(/\\/g, "/")}'\n`;
  const lf = path.join(SEG, `${name}.txt`);
  fs.writeFileSync(lf, list);
  const dur = acc;
  const out = path.join(SEG, `${name}.mp4`);
  const place = popup
    ? `scale=-2:900,pad=1920:1080:(1920-iw)/2:30:color=0x0f1a33` // popup page shown at its own aspect, centred
    : `scale=1920:960,pad=1920:1080:0:0:color=0x0f1a33`;
  const vf = `fps=${FPS},${place},fade=t=in:st=0:d=0.3,fade=t=out:st=${(dur - 0.3).toFixed(3)}:d=0.3`;
  ff(["-f", "concat", "-safe", "0", "-i", lf, "-vf", vf, "-t", dur.toFixed(3), ...ENC, out]);
  const cues = cueAbs.map((c) => ({ t: Math.max(0, mapT(c.abs)), text: c.text }));
  segments.push({ file: out, dur, cues });
}

// ------------------------------------------------------------------ captions
const ts = (s, sep) => {
  const ms = Math.round(s * 1000);
  const h = Math.floor(ms / 3600000), m = Math.floor((ms % 3600000) / 60000), x = Math.floor((ms % 60000) / 1000), r = ms % 1000;
  return sep === "," ? `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(x).padStart(2, "0")},${String(r).padStart(3, "0")}`
    : `${h}:${String(m).padStart(2, "0")}:${String(x).padStart(2, "0")}.${String(Math.floor(r / 10)).padStart(2, "0")}`;
};

function captions() {
  const all = [];
  let off = 0;
  for (const s of segments) {
    s.cues.forEach((c, i) => {
      const next = i + 1 < s.cues.length ? s.cues[i + 1].t : s.dur - 0.35;
      all.push({ a: off + c.t + 0.15, b: off + next, text: c.text });
    });
    off += s.dur;
  }
  const srt = all.map((c, i) => `${i + 1}\n${ts(c.a, ",")} --> ${ts(c.b, ",")}\n${c.text}\n`).join("\n");
  fs.writeFileSync(path.join(DEMO, "subtitles.srt"), "\ufeff" + srt);
  const ass = `[Script Info]
ScriptType: v4.00+
PlayResX: 1920
PlayResY: 1080
WrapStyle: 0
ScaledBorderAndShadow: yes

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Cap,Microsoft JhengHei,38,&H00FFFFFF,&H00FFFFFF,&H00000000,&H00000000,-1,0,0,0,100,100,0,0,1,0,0,5,90,90,0,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
${all.map((c) => `Dialogue: 0,${ts(c.a)},${ts(c.b)},Cap,,0,0,0,,{\\pos(960,${1080 - BAR / 2})}${c.text}`).join("\n")}
`;
  const af = path.join(WORK, "captions.ass");
  fs.writeFileSync(af, ass);
  return { af, total: off, count: all.length };
}

// ------------------------------------------------------------------ main
await renderCards();
stillCard("title", 5);
diagram("d01", path.join(ROOT, "docs/diagrams/png/01-system-architecture.png"), 11, [
  { t: 0.3, text: "沒有資安人員的中小企業，難以判斷風險先後、也難確認是否改善" },
  { t: 5.4, text: "CyberShield AI 把證據整理成看得懂、能處理、可驗證的待辦事項" },
]);
recorded("s2-dashboard");
recorded("s3-message");
recorded("s3b-scanners");
recorded("s4-finding");
recorded("s5-task");
diagram("d05", path.join(ROOT, "docs/diagrams/png/05-security-risk-management-lifecycle.png"), 7, [
  { t: 0.3, text: "生命週期：發現 → 排序 → 任務 → 重新掃描或第二人確認 → 結案，全程稽核" },
]);
recorded("s6-extension");
recorded("s6b-popup", { popup: true });
stillCard("manual", 7);
recorded("s7-intel-federation");
stillCard("future", 9, [{ t: 0.3, text: "區分已實作、實驗與規劃；SHA-256 只是完整性檢查，不是數位簽章" }]);
stillCard("end", 6);

const { af, total, count } = captions();
const list = path.join(SEG, "all.txt");
fs.writeFileSync(list, segments.map((s) => `file '${s.file.replace(/\\/g, "/")}'`).join("\n"));
const assArg = af.replace(/\\/g, "/").replace(/^([A-Za-z]):/, "$1\\:");
const vf = `drawbox=x=0:y=${1080 - BAR}:w=1920:h=${BAR}:color=0x0f1a33:t=fill:enable='between(t,0,${total})',ass='${assArg}'`;
const master = path.join(OUT, "cybershield-demo-master.mp4");
// captions are only drawn in the bar; the bar is already dark in every segment, drawbox keeps it uniform
ff(["-f", "concat", "-safe", "0", "-i", list, "-f", "lavfi", "-i", "anullsrc=r=48000:cl=stereo", "-vf", vf, "-shortest",
  "-c:v", "libx264", "-preset", "slow", "-crf", "12", "-pix_fmt", "yuv420p", "-r", String(FPS), "-c:a", "aac", "-b:a", "96k", "-movflags", "+faststart", master]);
const release = path.join(OUT, "cybershield-demo.mp4");
ff(["-i", master, "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-profile:v", "high", "-level", "4.1", "-pix_fmt", "yuv420p", "-r", String(FPS),
  "-c:a", "copy", "-movflags", "+faststart", release]);
// cover = title card; GIF preview = message check scene (about 8 s), 960 px wide
fs.copyFileSync(path.join(WORK, "cards", "title.png"), path.join(DEMO, "demo-cover.png"));
const s3 = segments.find((s) => s.file.endsWith("s3-message.mp4"));
let gifStart = 0;
for (const s of segments) { if (s === s3) break; gifStart += s.dur; }
const pal = path.join(WORK, "palette.png");
const g = `fps=10,scale=960:-1:flags=lanczos`;
ff(["-ss", String(gifStart + 9), "-t", "8", "-i", master, "-vf", `${g},palettegen=max_colors=128:stats_mode=diff`, pal]);
ff(["-ss", String(gifStart + 9), "-t", "8", "-i", master, "-i", pal, "-lavfi", `${g}[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=4`, path.join(DEMO, "demo-preview.gif")]);
console.log(`segments=${segments.length} duration=${total.toFixed(1)}s captions=${count}`);
for (const f of [master, release, path.join(DEMO, "demo-preview.gif")]) console.log(f, (fs.statSync(f).size / 1e6).toFixed(1), "MB");
