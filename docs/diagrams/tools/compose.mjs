// Compose a whitepaper-style 16:9 SVG (1920x1080) from an Archify-exported diagram SVG and a notes file.
// Usage (repo root): node docs/diagrams/tools/compose.mjs <name> <archify.svg>
//   reads  docs/diagrams/src/<name>.notes.json
//   writes docs/diagrams/svg/<name>.svg
// The Archify SVG is embedded inline (nested <svg>), its fonts are switched to a Traditional-Chinese sans
// stack, and a shared header, status legend, notes panel and footer are drawn around it, so all six diagrams
// share one palette, typography and legend. No network access; deterministic output.
import fs from "node:fs";
import path from "node:path";

const [name, archifySvgPath] = process.argv.slice(2);
if (!name || !archifySvgPath) throw new Error("usage: compose.mjs <name> <archify.svg>");
const notes = JSON.parse(fs.readFileSync(`docs/diagrams/src/${name}.notes.json`, "utf8"));

const W = 1920, H = 1080;
const FONT = "'Noto Sans TC','Microsoft JhengHei','PingFang TC','Heiti TC',sans-serif";
const C = {
  navy: "#0B2545", ink: "#1F2A37", slate: "#4A5B6E", muted: "#6B7C8F", rule: "#D5DEE8",
  panel: "#F5F8FB", teal: "#0F766E", amber: "#B45309", gray: "#64748B",
};
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const t = (x, y, s, { size = 14, weight = 400, fill = C.ink, anchor = "start" } = {}) =>
  `<text x="${x}" y="${y}" text-anchor="${anchor}" style="font-family:${FONT};font-size:${size}px;font-weight:${weight};fill:${fill}">${esc(s)}</text>`;

// Width estimate: CJK/fullwidth = 1em, other = 0.56em. Used only for wrapping panel text.
const charW = (ch, size) => (/[⺀-鿿＀-￯　-〿]/.test(ch) ? size : size * 0.56);
function wrap(text, size, max) {
  // Tokens: one CJK/fullwidth char, or an ASCII word with its trailing spaces (never split mid-word).
  const tokens = String(text).match(/[⺀-鿿＀-￯　-〿]|[^\s⺀-鿿＀-￯　-〿]+\s*|\s+/g) || [];
  const lines = [];
  let line = "", w = 0;
  const noLead = /^[，。；、：）」』！？,.;:)]/;
  for (const tok of tokens) {
    const tw = [...tok].reduce((a, ch) => a + charW(ch, size), 0);
    // Wrap, but never start a line with closing punctuation (it stays on the previous line).
    if (w + tw > max && line.trim() && !noLead.test(tok)) { lines.push(line.trimEnd()); line = ""; w = 0; if (!tok.trim()) continue; }
    line += tok; w += tw;
  }
  if (line.trim()) lines.push(line.trimEnd());
  // Avoid an orphan last line of one or two CJK characters: move the previous line's last token down.
  const last = lines[lines.length - 1];
  if (lines.length > 1 && [...last].length <= 2) {
    const prev = lines[lines.length - 2];
    const m = prev.match(/([⺀-鿿＀-￯　-〿]{1,2}|[^\s⺀-鿿＀-￯　-〿]+)$/);
    if (m && m[0].length < prev.length) { lines[lines.length - 2] = prev.slice(0, -m[0].length); lines[lines.length - 1] = m[0] + last; }
  }
  return lines;
}

// ---- embed Archify SVG ----
let inner = fs.readFileSync(archifySvgPath, "utf8").replace(/^<\?xml[^>]*>\s*/, "");
inner = inner.replace(/font-family:[^;"}]+/g, `font-family: ${FONT}`);
// Whitepaper look: white canvas, no decorative blueprint grid.
inner = inner.replace(/(<rect class="archify-bake-background"[^>]*fill=")[^"]*"/, '$1#FFFFFF"');
inner = inner.replace(/<rect width="100%" height="100%" fill="url\(#grid\)"\s*\/>/, "");
// Status tags (已實作／實驗性／規劃中) are Archify "fine" detail text at 7px; raise to 9px bold so the
// status stays legible when the figure is printed or embedded small. The tag sits alone on the bottom line
// of a 76px node box, so the larger size does not collide with the sublabel above it.
inner = inner.replace(/(<text data-detail="fine"[^>]*?)font-size="7"/g, '$1font-size="9" font-weight="600"');
const vb = inner.match(/viewBox="0 0 ([\d.]+) ([\d.]+)"/);
if (!vb) throw new Error("archify svg has no viewBox");
// layout "side" (default): diagram left, notes panel right.
// layout "wide": diagram spans the full width (for long horizontal diagrams such as the 05 lifecycle),
// sized to its aspect ratio; the status legend and notes panels sit below it as columns.
const wide = notes.layout === "wide";
let area, fit;
if (wide) {
  const fw = W - 64 - 16, fh = Math.round(fw * Number(vb[2]) / Number(vb[1]));
  area = { x: 32, y: 108, w: W - 64, h: fh + 16 + 56 };
  fit = { x: area.x + 8, y: area.y + 8, w: fw, h: fh };
} else {
  area = { x: 32, y: 108, w: 1428, h: 916 };
  fit = { x: area.x + 8, y: area.y + 8, w: area.w - 16, h: area.h - 64 }; // bottom 48px: line legend
}
inner = inner.replace(/<svg\b([^>]*?)\swidth="[\d.]+"\s+height="[\d.]+"/,
  `<svg$1 x="${fit.x}" y="${fit.y}" width="${fit.w}" height="${fit.h}" preserveAspectRatio="xMidYMid meet"`);

// ---- header ----
const out = [];
out.push(`<?xml version="1.0" encoding="UTF-8"?>`);
out.push(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" lang="zh-TW" role="img" aria-labelledby="cs-title cs-desc">`);
out.push(`<title id="cs-title">${esc(notes.title)}</title><desc id="cs-desc">${esc(notes.subtitle)}</desc>`);
out.push(`<rect width="${W}" height="${H}" fill="#FFFFFF"/>`);
out.push(`<rect x="0" y="0" width="${W}" height="6" fill="${C.navy}"/>`);
out.push(t(40, 52, notes.title, { size: 30, weight: 700, fill: C.navy }));
out.push(t(40, 84, notes.subtitle, { size: 15, fill: C.slate }));
out.push(t(W - 40, 48, "CyberShield AI ｜ Research Prototype v0.1.2-alpha", { size: 14, fill: C.muted, anchor: "end" }));
out.push(t(W - 40, 72, `依據 main@${notes.revision} ｜ ${notes.date}`, { size: 13, fill: C.muted, anchor: "end" }));
const sc = { implemented: [C.teal, "整體狀態：已實作 Implemented"], experimental: [C.amber, "整體狀態：實驗性 Experimental（單機模擬）"], mixed: [C.navy, "整體狀態：已實作＋實驗性／規劃中（分別標示）"] }[notes.status];
out.push(`<rect x="${W - 40 - 360}" y="82" width="360" height="20" rx="4" fill="none" stroke="${sc[0]}" stroke-width="1.2"/>`);
out.push(t(W - 40 - 180, 97, sc[1], { size: 12, weight: 700, fill: sc[0], anchor: "middle" }));
out.push(`<line x1="40" y1="${area.y - 6}" x2="${W - 40}" y2="${area.y - 6}" stroke="${C.rule}"/>`);

// ---- diagram ----
out.push(`<rect x="${area.x}" y="${area.y}" width="${area.w}" height="${area.h}" rx="8" fill="#FFFFFF" stroke="${C.rule}"/>`);
out.push(inner);
// Line legend (colours/dash patterns copied from the Archify blueprint preset, .a-* classes).
{
  const ly = area.y + area.h - 24;
  out.push(`<line x1="${area.x + 16}" y1="${ly - 22}" x2="${area.x + area.w - 16}" y2="${ly - 22}" stroke="${C.rule}"/>`);
  out.push(t(area.x + 20, ly + 5, "線條", { size: 13, weight: 700, fill: C.navy }));
  const items = notes.lines || [
    ["#087f69", "", "主要請求／資料流"],
    ["#6d93a5", "", "一般呼叫／資料流"],
    ["#b32f50", "5,5", "跨信任邊界或受安全控制（權杖、份額、RLS）"],
    ["#6757a8", "4,4", "非同步、管理者手動、使用者選用或規劃中（見標籤）"],
  ];
  let lx = area.x + 70;
  for (const [color, dash, label] of items) {
    out.push(`<line x1="${lx}" y1="${ly}" x2="${lx + 40}" y2="${ly}" stroke="${color}" stroke-width="2" ${dash ? `stroke-dasharray="${dash}"` : ""}/>`);
    out.push(`<path d="M ${lx + 40} ${ly - 4} L ${lx + 47} ${ly} L ${lx + 40} ${ly + 4} Z" fill="${color}"/>`);
    out.push(t(lx + 56, ly + 5, label, { size: 13, fill: C.slate }));
    lx += 56 + [...label].reduce((a, ch) => a + charW(ch, 13), 0) + 36;
  }
}

// ---- notes panel(s) ----
const legend = [
  [C.teal, "", "已實作 Implemented", "v0.1.2-alpha 有程式與測試"],
  [C.amber, "6 4", "實驗性 Experimental", "研究原型；單機模擬，非真實部署"],
  [C.gray, "2 4", "規劃中 Planned", "尚未實作，見 ROADMAP"],
];
function drawLegend(ix, y) {
  out.push(t(ix, y, "狀態標示 Status", { size: 16, weight: 700, fill: C.navy }));
  y += 14;
  for (const [color, dash, label, desc] of legend) {
    out.push(`<rect x="${ix}" y="${y + 6}" width="34" height="20" rx="4" fill="#fff" stroke="${color}" stroke-width="2" ${dash ? `stroke-dasharray="${dash}"` : ""}/>`);
    out.push(t(ix + 46, y + 21, label, { size: 14, weight: 700, fill: color }));
    out.push(t(ix + 46, y + 39, desc, { size: 12.5, fill: C.slate }));
    y += 48;
  }
  out.push(t(ix, y + 10, "各元件的狀態寫在元件底部標籤。", { size: 12.5, fill: C.muted }));
  return y + 30;
}
function drawSection(sec, ix, iw, y, rule) {
  if (rule) out.push(`<line x1="${ix}" y1="${y}" x2="${ix + iw}" y2="${y}" stroke="${C.rule}"/>`);
  y += rule ? 28 : 0;
  out.push(t(ix, y, sec.title, { size: 16, weight: 700, fill: C.navy }));
  y += 8;
  for (const item of sec.items) {
    const lines = wrap(item, 13.5, iw - 16);
    lines.forEach((ln, i) => {
      y += 21;
      if (i === 0) out.push(`<circle cx="${ix + 4}" cy="${y - 5}" r="2.6" fill="${C.teal}"/>`);
      out.push(t(ix + 16, y, ln, { size: 13.5, fill: C.ink }));
    });
    y += 4;
  }
  return y + 10;
}
let y;
if (wide) {
  // Columns below the diagram: legend, then one column per notes panel.
  const top = area.y + area.h + 16, bottom = 1024, gap = 16;
  const cols = 1 + notes.panels.length;
  const cw = (W - 64 - gap * (cols - 1)) / cols;
  y = 0;
  for (let c = 0; c < cols; c++) {
    const cx = 32 + c * (cw + gap);
    out.push(`<rect x="${cx}" y="${top}" width="${cw}" height="${bottom - top}" rx="8" fill="${C.panel}" stroke="${C.rule}"/>`);
    const yb = c === 0 ? drawLegend(cx + 20, top + 34) : drawSection(notes.panels[c - 1], cx + 20, cw - 40, top + 34, false);
    if (yb > bottom - 8) throw new Error(`${name}: column ${c} overflows by ${Math.round(yb - bottom)}px`);
    y = Math.max(y, yb);
  }
} else {
  const px = 1484, pw = W - 40 - px;
  out.push(`<rect x="${px}" y="${area.y}" width="${pw}" height="${area.h}" rx="8" fill="${C.panel}" stroke="${C.rule}"/>`);
  const ix = px + 20, iw = pw - 40;
  y = drawLegend(ix, area.y + 34);
  for (const sec of notes.panels) y = drawSection(sec, ix, iw, y, true);
  if (y > area.y + area.h - 8) throw new Error(`${name}: notes panel overflows by ${Math.round(y - (area.y + area.h))}px`);
}

// ---- footer ----
out.push(t(40, H - 26, `來源：${notes.sources}`, { size: 12.5, fill: C.muted }));
out.push(t(W - 40, H - 26, "圖面：Archify 3.3.2（JSON 原始檔）＋ docs/diagrams/tools/compose.mjs", { size: 12.5, fill: C.muted, anchor: "end" }));
out.push(`</svg>`);

fs.mkdirSync("docs/diagrams/svg", { recursive: true });
fs.writeFileSync(`docs/diagrams/svg/${name}.svg`, out.join("\n") + "\n");
console.log(`composed docs/diagrams/svg/${name}.svg (panel bottom ${Math.round(y)}${wide ? ", wide layout" : ` / ${area.y + area.h}`})`);
