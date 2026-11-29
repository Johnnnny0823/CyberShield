import { describe, expect, it } from "vitest";
import { compileCustom, customRuleProblem, detectSensitive, probeRegex, regexRisk } from "../src/lib/privacy";

// K9 (SELF_SECURITY_AUDIT): user-defined Privacy Shield rules must not be able to freeze the browser.
const EVIL = [
  String.raw`(a+)+$`,
  String.raw`(a*)*b`,
  String.raw`(\d+)*x`,
  String.raw`(a|aa)+b`,
  String.raw`(.*a){12}`,
  String.raw`(\w+\s?)+$`,
  String.raw`^(a+)+$`,
  String.raw`(x+x+)+y`,
  String.raw`a*a*a*b`,
  String.raw`(a)\1`,
  String.raw`(?=a)a`,
  String.raw`a{1,5000}`,
];
const SAFE = [
  String.raw`EMP-\d{6}`,
  String.raw`[A-Z]{2}\d{8}`,
  String.raw`專案代號[A-Z]{3}-\d{4}`,
  String.raw`PRJ-[0-9]{4}-[A-Z]{2}`,
  String.raw`\bINV\d{6,10}\b`,
];

describe("custom rule ReDoS screening", () => {
  for (const p of EVIL) it(`rejects ${p}`, () => expect(customRuleProblem({ name: "x", pattern: p })).not.toBeNull());
  for (const p of SAFE) it(`accepts ${p}`, () => expect(customRuleProblem({ name: "x", pattern: p })).toBeNull());

  it("gives a human-readable reason", () => {
    expect(regexRisk(String.raw`(a+)+$`)).toContain("巢狀");
    expect(regexRisk(String.raw`(a)\1`)).toContain("反向參照");
  });

  it("accepted rules stay fast on adversarial input (measured worst case)", () => {
    for (const p of SAFE) expect(probeRegex(new RegExp(p, "g"))).toBeLessThan(10);
    const text = ("EMP-12345".repeat(600) + "a".repeat(2000)).slice(0, 20000);
    const custom = compileCustom(SAFE.map((pattern, i) => ({ name: `r${i}`, pattern })));
    const t0 = performance.now();
    detectSensitive(text, custom);
    expect(performance.now() - t0).toBeLessThan(200);
  });

  it("compileCustom drops unsafe rules instead of compiling them", () => {
    const names = compileCustom([
      { name: "bad", pattern: String.raw`(a+)+$` },
      { name: "ok", pattern: String.raw`EMP-\d{6}` },
    ]).map(([n]) => n);
    expect(names).toEqual(["ok"]);
  });
});
