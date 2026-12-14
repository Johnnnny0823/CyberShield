// Port of backend/app/analyzers/message_url.py (ParsedURL + analyze_url). Purely lexical: never fetches or
// resolves anything. Parity with the backend is enforced by fixtures/rules/test_vectors.json (H8).
import { toUnicodeHost } from "./punycode";
import {
  BLOCKED_DOMAINS,
  BRANDS,
  HEURISTIC_TLDS,
  OFFICIAL_DOMAINS,
  SHORTENERS,
  SUFFIXES,
  finding,
  type Finding,
} from "./rules";

export function refang(u: string): string {
  return u
    .replaceAll("hxxp", "http")
    .replaceAll("[:]", ":")
    .replaceAll("[.]", ".")
    .replaceAll("(.)", ".")
    .replace(/[).,;!?」』】]+$/u, "");
}

/** Public-suffix aware registered domain; unknown/reserved TLDs fall back to the last two labels (as backend). */
export function splitDomain(asciiHost: string): { registered: string; suffix: string; subdomain: string } {
  const labels = asciiHost.split(".").filter(Boolean);
  for (let i = 0; i < labels.length; i++) {
    const cand = labels.slice(i).join(".");
    const parent = labels.slice(i + 1).join(".");
    let suffix: string | null = null;
    if (SUFFIXES.has("!" + cand)) suffix = parent;
    else if (SUFFIXES.has(cand) || (parent && SUFFIXES.has("*." + parent))) suffix = cand;
    if (suffix !== null && suffix !== "") {
      const sLen = suffix.split(".").length;
      const domainIdx = labels.length - sLen - 1;
      if (domainIdx < 0) return { registered: suffix, suffix, subdomain: "" };
      return {
        registered: `${labels[domainIdx]}.${suffix}`,
        suffix,
        subdomain: labels.slice(0, domainIdx).join("."),
      };
    }
  }
  return {
    registered: labels.slice(-2).join("."),
    suffix: labels.length > 1 ? labels[labels.length - 1] : "",
    subdomain: labels.slice(0, -2).join("."),
  };
}

export interface ParsedURL {
  raw: string;
  url: string;
  scheme: string;
  userinfo: boolean;
  port: number | null;
  asciiHost: string;
  unicodeHost: string;
  idn: boolean;
  percentEncodedHost: boolean;
  path: string;
  isIp: boolean;
  registered: string;
  suffix: string;
  subdomain: string;
}

function toAscii(host: string): string {
  try {
    return new URL(`http://${host}/`).hostname;
  } catch {
    return host;
  }
}

export function parseUrl(raw: string): ParsedURL {
  let u = refang(raw);
  if (u.toLowerCase().startsWith("www.")) u = "http://" + u;
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^#]*)/i.exec(u);
  if (!m) throw new Error("malformed");
  const scheme = m[1].toLowerCase();
  const netloc = m[2];
  const userinfo = netloc.includes("@");
  const hostport = netloc.slice(netloc.lastIndexOf("@") + 1);
  let host = hostport;
  let port: number | null = null;
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(hostport);
  if (v6) {
    host = v6[1];
    port = v6[2] ? Number(v6[2]) : null;
  } else {
    const pm = /^(.*):(\d*)$/.exec(hostport);
    if (pm) {
      host = pm[1];
      port = pm[2] ? Number(pm[2]) : null;
    }
  }
  const percentEncodedHost = hostport.includes("%");
  try {
    host = decodeURIComponent(host);
  } catch {
    /* keep raw */
  }
  host = host.replace(/^\.+|\.+$/g, "").toLowerCase();
  let asciiHost = host;
  let unicodeHost = host;
  let idn = false;
  if (/[^\x00-\x7f]/.test(host)) {
    asciiHost = toAscii(host);
    idn = true;
  } else if (host.includes("xn--")) {
    unicodeHost = toUnicodeHost(host);
    idn = true;
  }
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || /^(0x[0-9a-f]+|\d{8,10})$/.test(host);
  const d = splitDomain(asciiHost);
  return {
    raw,
    url: u,
    scheme,
    userinfo,
    port,
    asciiHost,
    unicodeHost,
    idn,
    percentEncodedHost,
    path: m[3] || "",
    isIp,
    ...d,
  };
}

function scripts(label: string): Set<string> {
  const out = new Set<string>();
  for (const ch of label) {
    if (!/\p{L}/u.test(ch)) continue;
    if (/\p{Script=Latin}/u.test(ch)) out.add("LATIN");
    else if (/\p{Script=Cyrillic}/u.test(ch)) out.add("CYRILLIC");
    else if (/\p{Script=Greek}/u.test(ch)) out.add("GREEK");
    else if (/\p{Script=Armenian}/u.test(ch)) out.add("ARMENIAN");
    else out.add("OTHER");
  }
  return out;
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0)));
    }
    prev = cur;
  }
  return prev[b.length];
}

const HOMOGLYPH: Record<string, string> = { "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a", $: "s" };
/** Same as backend max_edits (ADR-039): 1 edit for labels shorter than 8, otherwise 2. */
export function maxEdits(label: string): number {
  return label.length < 8 ? 1 : 2;
}

export function skeleton(s: string): string {
  return [...s.toLowerCase()]
    .map((c) => HOMOGLYPH[c] ?? c)
    .join("")
    .replaceAll("rn", "m")
    .replaceAll("vv", "w")
    .replaceAll("-", "");
}

// SF-4: Finding.detail is reported to the Dashboard. A percent-encoded host decodes to whatever text the page chose
// (spaces, instructions), so only a host that looks like a hostname/IP is echoed; anything else becomes a fixed label.
// Detection is unchanged: this only affects the detail text.
const HOST_ASCII_SAFE = /^[a-z0-9._:\[\]-]{1,253}$/i;
const HOST_UNICODE_SAFE = /^[\p{L}\p{M}\p{N}.-]{1,253}$/u;
function hostLabel(h: string, unicode = false): string {
  return (unicode ? HOST_UNICODE_SAFE : HOST_ASCII_SAFE).test(h) ? h : "（非標準主機名稱，已省略）";
}

export function analyzeUrl(raw: string): Finding[] {
  let p: ParsedURL;
  try {
    p = parseUrl(raw);
  } catch {
    return [];
  }
  const out: Finding[] = [];
  const add = (rule: string, detail = "") => out.push(finding(rule, detail, p.registered));
  if (p.isIp) add("URL-IP-HOST", `host=${hostLabel(p.asciiHost)}`);
  if (p.userinfo) add("URL-USERINFO", `實際主機：${hostLabel(p.asciiHost)}`);
  if (p.idn) {
    const sc = scripts(p.unicodeHost.replaceAll(".", ""));
    const mixed = sc.has("LATIN") && (sc.has("CYRILLIC") || sc.has("GREEK") || sc.has("ARMENIAN"));
    add(
      mixed ? "URL-IDN-HOMOGRAPH" : "URL-IDN",
      `顯示：${hostLabel(p.unicodeHost, true)}；編碼：${hostLabel(p.asciiHost)}`,
    );
  }
  if (p.percentEncodedHost) add("URL-ENCODED-HOST");
  if (p.scheme === "http") add("URL-NO-TLS");
  if (p.port !== null && p.port !== 80 && p.port !== 443) add("URL-NONSTD-PORT", `port=${p.port}`);
  if (SHORTENERS.has(p.registered)) add("URL-SHORTENER");
  const tld = p.suffix.split(".").pop() ?? "";
  if (HEURISTIC_TLDS.has(tld)) add("URL-HEURISTIC-TLD", `.${p.suffix}`);
  if (p.subdomain.split(".").filter(Boolean).length >= 4) add("URL-MANY-SUBDOMAINS");
  if (p.url.length > 200) add("URL-LONG");
  if (BLOCKED_DOMAINS.has(p.registered)) add("INTEL-DOMAIN-MATCH", "本地測試情資（fixture）");

  if (!OFFICIAL_DOMAINS.has(p.registered) && !p.isIp) {
    const regLabel = p.registered.split(".")[0];
    for (const brand of BRANDS) {
      for (const od of brand.domains) {
        const odLabel = od.split(".")[0];
        if (odLabel.length < 4) continue;
        if (
          regLabel !== odLabel &&
          (levenshtein(regLabel, odLabel) <= maxEdits(odLabel) || skeleton(regLabel) === skeleton(odLabel))
        ) {
          add("URL-LOOKALIKE", `brand=${brand.name}; near=${od}`);
          break;
        }
      }
      const hay = `${p.subdomain}.${p.path}`.toLowerCase();
      const kw = brand.keywords.find((k) => /^[\x00-\x7f]+$/.test(k) && k.length >= 4 && hay.includes(k));
      if (kw && !out.some((f) => f.rule_id === "URL-LOOKALIKE")) add("URL-BRAND-IN-SUBDOMAIN", `brand=${brand.name}`);
    }
  }
  return out;
}
