import { describe, expect, it } from "vitest";
import { NOT_COVERED, matchesPattern, shieldStatus } from "../src/lib/shieldstatus";

const SITES = ["https://claude.ai/*", "https://chatgpt.com/*"];
const base = { moduleEnabled: true, url: "https://claude.ai/chat/1", supportedPatterns: SITES, permitted: true };

describe("AI Privacy Shield status (user must see when NOT protected)", () => {
  it("matches only the exact supported host", () => {
    expect(matchesPattern("https://claude.ai/new", "https://claude.ai/*")).toBe(true);
    expect(matchesPattern("https://claude.ai.evil.example/", "https://claude.ai/*")).toBe(false);
    expect(matchesPattern("http://claude.ai/", "https://claude.ai/*")).toBe(false);
  });
  it("reports each unprotected situation", () => {
    expect(shieldStatus({ ...base, moduleEnabled: false, probe: null }).level).toBe("off");
    expect(shieldStatus({ ...base, url: "https://example.com/", probe: null }).message).toContain("不在");
    expect(shieldStatus({ ...base, permitted: false, probe: null }).message).toContain("尚未授權");
    expect(shieldStatus({ ...base, probe: { active: false, inputs: 1 } }).message).toContain("重新整理");
    const redesign = shieldStatus({ ...base, probe: { active: true, inputs: 0 } });
    expect(redesign.level).toBe("warning");
    expect(redesign.message).toContain("改版");
  });
  it("reports protection only when the script runs and found an input", () => {
    expect(shieldStatus({ ...base, probe: { active: true, inputs: 2 } }).level).toBe("protected");
  });
  it("lists channels it cannot cover", () => {
    expect(NOT_COVERED.join()).toContain("上傳檔案");
    expect(NOT_COVERED.join()).toContain("App");
  });
});
