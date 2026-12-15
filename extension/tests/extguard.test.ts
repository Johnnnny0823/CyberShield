import { describe, expect, it } from "vitest";
import { assess, diff, type ExtInfo } from "../src/lib/extguard";

const base: ExtInfo = {
  id: "a",
  name: "Notes",
  version: "1.0",
  enabled: true,
  installType: "normal",
  permissions: ["storage"],
  hostPermissions: [],
};

describe("Extension Guardian", () => {
  it("explains broad access without calling it malware", () => {
    const a = assess({ ...base, permissions: ["cookies", "webRequest"], hostPermissions: ["<all_urls>"] });
    expect(a.score).toBe(3);
    expect(a.reasons.join()).toContain("所有網站");
    expect(a.reasons.join()).not.toMatch(/惡意|malware/i);
  });
  it("low-privilege extension scores 0", () => expect(assess(base).score).toBe(0));
  it("sideloaded extensions are highlighted", () => expect(assess({ ...base, installType: "sideload" }).score).toBe(2));
  it("reports new permissions and version changes", () => {
    const changes = diff(
      [base],
      [
        { ...base, version: "1.1", permissions: ["storage", "history"] },
        { ...base, id: "b", name: "New" },
      ],
    );
    expect(changes).toEqual(["Notes 新增權限：history", "Notes 版本 1.0 → 1.1", "新安裝：New"]);
  });
});
