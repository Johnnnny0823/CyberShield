import { describe, expect, it } from "vitest";
import { EMPTY_STATS_TEXT, describePrivacyStats } from "../src/lib/privacystats";

describe("options page local stats (display only)", () => {
  it("empty or malformed storage gives no rows, so the page shows the empty state", () => {
    for (const raw of [undefined, null, {}, [], "x", 3]) expect(describePrivacyStats(raw)).toEqual([]);
    expect(EMPTY_STATS_TEXT).toContain("目前沒有偵測紀錄");
  });

  it("maps built-in categories to Traditional Chinese labels and sorts by count", () => {
    expect(describePrivacyStats({ email: 2, credit_card: 5, github_token: 1 })).toEqual([
      { key: "credit_card", label: "信用卡號", count: 5 },
      { key: "email", label: "電子郵件地址", count: 2 },
      { key: "github_token", label: "GitHub 權杖", count: 1 },
    ]);
  });

  it("labels company custom rules and drops non-positive or non-integer values", () => {
    expect(describePrivacyStats({ project_code: 3, bad: -1, nan: Number.NaN, frac: 1.5, str: "4" })).toEqual([
      { key: "project_code", label: "自訂：project_code", count: 3 },
    ]);
  });
});
