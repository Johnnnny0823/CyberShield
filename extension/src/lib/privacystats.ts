// Display helper for the options page "本機統計" (local AI Privacy Shield counters, never uploaded).
// Pure formatting: it does not change what is counted or reported.

const LABELS: Record<string, string> = {
  private_key: "私密金鑰",
  aws_access_key: "AWS 存取金鑰",
  github_token: "GitHub 權杖",
  slack_token: "Slack 權杖",
  google_api_key: "Google API 金鑰",
  api_key: "API 金鑰",
  jwt: "JWT 權杖",
  bearer_token: "Bearer 權杖",
  url_credentials: "網址內含帳密",
  email: "電子郵件地址",
  tw_national_id: "身分證字號",
  tw_mobile: "手機號碼",
  credit_card: "信用卡號",
};

export interface StatRow {
  key: string;
  label: string;
  count: number;
}

/** Rows sorted by count (desc), only valid positive integers; custom rule names are shown as 「自訂：name」. */
export function describePrivacyStats(raw: unknown): StatRow[] {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return [];
  const rows: StatRow[] = [];
  for (const [key, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v !== "number" || !Number.isInteger(v) || v <= 0) continue;
    rows.push({ key, label: LABELS[key] ?? `自訂：${key}`, count: v });
  }
  return rows.sort((a, b) => b.count - a.count || a.label.localeCompare(b.label, "zh-Hant"));
}

export const EMPTY_STATS_TEXT =
  "目前沒有偵測紀錄。啟用 AI Privacy Shield 後，在 AI 網站輸入金鑰或個資時，這裡會顯示各類別的次數（只存在本機）。";
