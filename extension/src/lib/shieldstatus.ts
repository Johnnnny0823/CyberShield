// AI Privacy Shield coverage shown in the popup (PRODUCT_USABILITY_REVIEW §4): the user must be able to tell when
// they are NOT protected — module off, site not supported or not authorised, script not loaded, or (after a site
// redesign) no input box found. Pure function so it can be unit-tested.

export const NOT_COVERED = [
  "上傳檔案（PDF、Excel、圖片）",
  "截圖或拖放",
  "在 AI 的桌面版或手機 App 輸入",
  "其他瀏覽器或未安裝擴充功能的電腦",
  "透過 API 或外掛程式送出的內容",
  "不在支援清單上的 AI 網站",
];

export type ShieldLevel = "protected" | "warning" | "off";

export interface ShieldInput {
  moduleEnabled: boolean;
  url: string | undefined;
  supportedPatterns: string[]; // e.g. "https://claude.ai/*"
  permitted: boolean; // host permission granted for this site
  probe: { active: boolean; inputs: number } | null; // null = could not inspect the page
}

export function matchesPattern(url: string, pattern: string): boolean {
  try {
    const u = new URL(url);
    const p = new URL(pattern.replace("/*", "/"));
    return u.protocol === p.protocol && u.hostname === p.hostname;
  } catch {
    return false;
  }
}

export function shieldStatus(i: ShieldInput): { level: ShieldLevel; message: string } {
  if (!i.moduleEnabled) return { level: "off", message: "AI Privacy Shield 未啟用（可在設定頁開啟）" };
  const supported = !!i.url && i.supportedPatterns.some((p) => matchesPattern(i.url!, p));
  if (!supported) return { level: "off", message: "此網站不在 AI Privacy Shield 的保護範圍" };
  if (!i.permitted)
    return { level: "warning", message: "此 AI 網站尚未授權，目前未受保護（到設定頁重新啟用即可授權）" };
  if (!i.probe) return { level: "warning", message: "無法檢查此頁，保護狀態未知" };
  if (!i.probe.active) return { level: "warning", message: "保護尚未在此頁載入，請重新整理頁面" };
  if (i.probe.inputs === 0)
    return { level: "warning", message: "此頁找不到可偵測的輸入框（網站可能改版），目前可能未受保護" };
  return { level: "protected", message: `已保護：輸入時會在本機檢查敏感資料（偵測到 ${i.probe.inputs} 個輸入框）` };
}
