// Rasterise the exported Archify SVGs into PNGs for print (A4) and slides (16:9).
// Usage (from repo root, Windows or Linux):
//   node docs/diagrams/tools/render-png.mjs docs/diagrams/svg/01-system-architecture.svg [...more.svg]
// Output: docs/diagrams/png/<name>.png at 2x (composed 1920x1080 SVG -> 3840x2160 PNG; 16:9 slides,
//         and A4 landscape at ~330 dpi when printed 29 cm wide).
// Uses the Playwright Chromium already installed for the frontend E2E tests (frontend/node_modules).
// Chinese glyphs come from the host's CJK fonts (Windows: Microsoft JhengHei); no network access is needed.
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";

const require = createRequire(path.resolve("frontend/package.json"));
const { chromium } = require("playwright");

const files = process.argv.slice(2);
if (!files.length) throw new Error("pass one or more SVG paths");
const outDir = path.resolve("docs/diagrams/png");
fs.mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch();
try {
  for (const file of files) {
    const svg = fs.readFileSync(file, "utf8");
    const m = svg.match(/viewBox="0 0 ([\d.]+) ([\d.]+)"/);
    if (!m) throw new Error(`${file}: no viewBox`);
    const [w, h] = [Number(m[1]), Number(m[2])];
    const name = path.basename(file, ".svg");
    const body = (inner, bw, bh) =>
      `<!doctype html><html><head><meta charset="utf-8"><style>html,body{margin:0;background:#fff}` +
      `body{width:${bw}px;height:${bh}px;display:flex;align-items:center;justify-content:center}</style></head><body>${inner}</body></html>`;

    // Composed SVGs are 1920x1080 (16:9). One PNG at 2x = 3840x2160 serves slides and A4 landscape (~330 dpi).
    const page = await browser.newPage({ viewport: { width: Math.ceil(w), height: Math.ceil(h) }, deviceScaleFactor: 2 });
    await page.setContent(body(svg, Math.ceil(w), Math.ceil(h)), { waitUntil: "load" });
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: path.join(outDir, `${name}.png`) });
    await page.close();
    console.log(`${name}: ${w}x${h} -> ${2 * w}x${2 * h} png`);
  }
} finally {
  await browser.close();
}
