// SF-3: the Dashboard API carries the device token and pairing code, so it must be HTTPS.
// Plain HTTP is allowed only on loopback (local development). Everything else is refused before any request.
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

export function apiBaseProblem(url: string): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "格式錯誤";
  }
  if (u.username || u.password) return "網址不可包含帳號密碼";
  if (u.protocol === "https:") return null;
  if (u.protocol === "http:")
    return LOOPBACK.has(u.hostname) ? null : "遠端 Dashboard 必須使用 https（http 只限本機 127.0.0.1 / localhost）";
  return "只支援 https（本機開發可用 http://127.0.0.1）";
}

/** Join the configured base with an API path, ignoring trailing slashes on the base. */
export function apiUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, "")}${path}`;
}
