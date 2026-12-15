import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  DOMAINS_PER_RULE,
  RULE_ID_BASE,
  buildBlockRules,
  describe as describeIntel,
  isStale,
  matchHost,
  verifyBundle,
  type IntelBundle,
  type IntelMeta,
} from "../src/lib/intel";

function bundle(domains: string[], over: Partial<IntelBundle> = {}): IntelBundle {
  return {
    feed: "tw165",
    title: "t",
    source_url: "s",
    license: "l",
    retrieved_at: new Date().toISOString(),
    latest_period: "11510",
    max_age_days: 45,
    count: domains.length,
    sha256: createHash("sha256").update(domains.join("\n")).digest("hex"),
    domains,
    ...over,
  };
}

describe("165 intel in the extension (ADR-040)", () => {
  it("verifies integrity and rejects truncation or tampering", async () => {
    const b = bundle(["a.example", "b.example"]);
    expect(await verifyBundle(b)).toBeNull();
    expect(await verifyBundle({ ...b, domains: ["a.example"] })).toContain("數量");
    expect(await verifyBundle({ ...b, domains: ["a.example", "evil.example"] })).toContain("雜湊");
  });

  it("packs many domains into few safe block rules, skipping non-ASCII", () => {
    const domains = Array.from({ length: 2500 }, (_, i) => `d${i}.example`).concat(["測試.example", "bad domain"]);
    const { rules, skipped } = buildBlockRules(domains);
    expect(rules).toHaveLength(Math.ceil(2500 / DOMAINS_PER_RULE));
    expect(skipped).toBe(2);
    expect(rules[0].id).toBe(RULE_ID_BASE);
    expect(rules[0].action.type).toBe("block");
    expect(rules[0].condition.resourceTypes).toEqual(["main_frame", "sub_frame"]);
    // 96,707 real domains would need 97 rules: far below the 30,000 dynamic-rule limit
    expect(Math.ceil(96_707 / DOMAINS_PER_RULE)).toBeLessThan(30_000);
  });

  it("matches the host or a parent domain, like requestDomains", () => {
    const set = new Set(["fake-invest-tw.example"]);
    expect(matchHost(set, "www.fake-invest-tw.example")).toBe("fake-invest-tw.example");
    expect(matchHost(set, "login.fake-invest-tw.example")).toBe("fake-invest-tw.example");
    expect(matchHost(set, "fake-invest-tw.example.evil.test")).toBeNull();
    expect(matchHost(set, "example")).toBeNull();
  });

  it("states staleness instead of silently trusting an old list", () => {
    const old = new Date(Date.now() - 60 * 86_400_000).toISOString();
    expect(isStale({ retrieved_at: old, max_age_days: 45 })).toBe(true);
    const meta = {
      ...bundle([]),
      etag: "",
      synced_at: new Date().toISOString(),
      rules: 0,
      skipped_non_ascii: 0,
      retrieved_at: old,
    } as IntelMeta;
    expect(describeIntel(meta, false).message).toContain("已過期");
    expect(describeIntel(null, false).message).toContain("尚未同步");
  });

  it("stale list keeps blocking but says so (blocking is not switched off by age)", () => {
    const old = new Date(Date.now() - 60 * 86_400_000).toISOString();
    const meta = {
      ...bundle([]),
      etag: "",
      synced_at: old,
      rules: 1,
      skipped_non_ascii: 0,
      retrieved_at: old,
    } as IntelMeta;
    const st = describeIntel(meta, true);
    expect(st.level).toBe("warning");
    expect(st.message).toContain("已過期");
  });

  it("status text matches the rules actually installed, never only the saved setting", () => {
    const meta = {
      ...bundle(["a.example"]),
      etag: "",
      synced_at: new Date().toISOString(),
      rules: 1,
      skipped_non_ascii: 0,
    } as IntelMeta;
    expect(describeIntel(meta, true, Date.now(), 1).message).toContain("已啟用自動封鎖");
    const missing = describeIntel(meta, true, Date.now(), 0); // setting on, no rule in effect
    expect(missing.level).toBe("warning");
    expect(missing.message).not.toContain("已啟用自動封鎖");
    const leftover = describeIntel(meta, false, Date.now(), 3); // setting off, rules still present
    expect(leftover.level).toBe("warning");
    expect(leftover.message).toContain("仍有 3 條");
    expect(describeIntel(meta, false, Date.now(), 0).message).toContain("只在你按");
  });
});
