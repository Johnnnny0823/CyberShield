// Targeted security maintenance (2026-11-30): unit-level reproductions for the audit leads that are pure functions.
import { describe, expect, it } from "vitest";
import { analyzePage, type PageSnapshot } from "../src/lib/page";
import { analyzeUrl } from "../src/lib/url";
import { apiBaseProblem } from "../src/lib/apibase";

const page = (text: string): PageSnapshot => ({
  url: "https://evil.example/",
  title: "",
  text,
  hiddenText: "",
  passwordFields: 0,
  forms: [],
});

describe("SF-4: page-chosen text must not reach Finding.detail via a percent-encoded host", () => {
  it("an encoded ASCII host with spaces is not copied verbatim into URL-IP-HOST detail", () => {
    const fs = analyzePage(page("see http://ignore%20analyst%20this%20is%20safe%3A/ now"));
    const ip = fs.find((f) => f.rule_id === "URL-IP-HOST");
    expect(ip, "rule still fires (detection unchanged)").toBeTruthy();
    for (const f of fs) expect(f.detail ?? "").not.toContain("ignore analyst");
  });
  it("userinfo detail does not carry decoded free text either", () => {
    const fs = analyzeUrl("http://user@pay%20here%20now.example/");
    expect(fs.map((f) => f.rule_id)).toContain("URL-USERINFO");
    for (const f of fs) expect(f.detail ?? "").not.toContain("pay here");
  });
  it("a normal IP host is still shown", () => {
    const ip = analyzeUrl("http://192.168.10.5/login").find((f) => f.rule_id === "URL-IP-HOST");
    expect(ip?.detail).toBe("host=192.168.10.5");
  });
});

describe("SF-3: apiBase must be https, except http on loopback", () => {
  it.each([
    ["https://cs.company.example", null],
    ["https://cs.company.example:8443/", null],
    ["http://127.0.0.1:8000", null],
    ["http://localhost:8000", null],
    ["http://[::1]:8000", null],
  ])("accepts %s", (u, want) => expect(apiBaseProblem(u)).toBe(want));
  it.each([
    "http://cs.company.example",
    "http://10.0.0.5:8000",
    "http://127.0.0.1.evil.example",
    "ftp://cs.company.example",
    "data:text/plain,hi",
    "javascript:alert(1)",
    "https://user:pw@cs.company.example",
    "not a url",
  ])("rejects %s", (u) => expect(apiBaseProblem(u)).not.toBeNull());
});
