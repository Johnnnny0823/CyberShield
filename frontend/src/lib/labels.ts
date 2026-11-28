export const SEVERITY_ZH: Record<string, string> = {
  critical: "嚴重",
  high: "高",
  medium: "中",
  low: "低",
  info: "資訊",
  no_known_indicator: "未偵測到已知特徵",
  pending: "處理中",
  unknown: "未知",
};
export const CONFIDENCE_ZH: Record<string, string> = { confirmed: "已確認", likely: "很可能", possible: "可能", unknown: "未知" };
export const STATUS_ZH: Record<string, string> = {
  open: "待處理",
  needs_confirmation: "待確認",
  accepted_risk: "接受風險",
  remediated: "已修補",
  false_positive: "誤報",
};
export const ORIGIN_ZH: Record<string, string> = {
  authorized_real: "授權實際資料",
  synthetic: "合成資料",
  fixture: "本地測試情資",
  demo: "示範資料",
};
export const MODULE_ZH: Record<string, string> = {
  message_url: "訊息/URL",
  skill_audit: "Skill 稽核",
  mcp_audit: "MCP 稽核",
  code_scan: "程式碼掃描",
  browser: "瀏覽器擴充功能",
};
export const KIND_ZH: Record<string, string> = {
  message: "訊息/URL 檢查",
  skill: "Skill 稽核",
  mcp: "MCP 稽核",
  code_scan: "程式碼掃描",
  sarif_import: "SARIF 匯入",
  browser: "瀏覽器回報",
};
export const ASSET_TYPE_ZH: Record<string, string> = {
  domain: "網域",
  web_app: "網站/應用",
  repository: "程式碼庫",
  server: "伺服器",
  saas: "SaaS 服務",
  email_account: "電子郵件帳號",
  ai_skill: "AI Skill",
  mcp_server: "MCP Server",
  other: "其他",
};
export const EXPOSURE_ZH: Record<string, string> = { internet: "對外", internal: "內部", unknown: "未知" };
export const ROLE_ZH: Record<string, string> = { owner: "擁有者", admin: "管理者", analyst: "分析人員", viewer: "檢視者" };
export const OUTCOME_ZH: Record<string, string> = { approved: "核准", rejected: "拒絕", pending: "待確認" };

export const fmtTime = (s: string) => new Date(s).toLocaleString("zh-TW", { hour12: false });
