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
export const CONFIDENCE_ZH: Record<string, string> = {
  confirmed: "已確認",
  likely: "很可能",
  possible: "可能",
  unknown: "未知",
};
export const STATUS_ZH: Record<string, string> = {
  open: "待處理",
  needs_confirmation: "待確認",
  accepted_risk: "接受風險",
  remediated: "已修補",
  false_positive: "誤報",
};
// Display only: the API / DB values stay as they are (UI_UX_REVIEW_2026-11-30 Phase D).
export const EVENT_STATUS_ZH: Record<string, string> = { open: "待查", confirmed: "確認相關", dismissed: "不相關" };
export const ANALYSIS_STATUS_ZH: Record<string, string> = {
  queued: "排隊中",
  running: "執行中",
  succeeded: "完成",
  completed: "完成",
  partial: "部分完成",
  failed: "失敗",
  timeout: "逾時",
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
  exposure: "外部曝險報告",
};
export const KIND_ZH: Record<string, string> = {
  message: "訊息/URL 檢查",
  skill: "Skill 稽核",
  mcp: "MCP 稽核",
  code_scan: "程式碼掃描",
  sarif_import: "SARIF 匯入",
  exposure_import: "曝險報告匯入",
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
export const ROLE_ZH: Record<string, string> = {
  owner: "擁有者",
  admin: "管理者",
  analyst: "分析人員",
  viewer: "檢視者",
};
export const OUTCOME_ZH: Record<string, string> = { approved: "核准", rejected: "拒絕", pending: "待確認" };

export const fmtTime = (s: string) => new Date(s).toLocaleString("zh-TW", { hour12: false });

export const AUDIT_ACTION_ZH: Record<string, string> = {
  "auth.login": "登入",
  "auth.login_failed": "登入失敗",
  "auth.logout": "登出",
  "auth.mfa_failed": "兩步驟驗證碼錯誤",
  "auth.switch_tenant": "切換企業",
  "account.password_changed": "變更密碼",
  "account.password_reset": "以重設連結設定新密碼",
  "account.reset_via_cli": "由伺服器指令重設帳號",
  "account.mfa_enabled": "啟用兩步驟驗證",
  "account.mfa_disabled": "停用兩步驟驗證",
  "account.recovery_codes_regenerated": "重新產生備用碼",
  "member.invited": "邀請成員",
  "member.invite_revoked": "撤銷邀請",
  "member.joined": "成員接受邀請",
  "member.reset_link_issued": "產生密碼重設連結",
  "member.mfa_reset": "重設成員的兩步驟驗證",
  "tenant.create": "建立企業",
  "tenant.seed_demo": "建立示範資料",
  "settings.update": "更新設定",
  "retention.purge": "刪除過期資料",
  "asset.create": "新增資產",
  "asset.update": "更新資產",
  "asset.delete": "刪除資產",
  "asset.authorize": "記錄掃描授權",
  "asset.reauthorize": "更新授權範圍",
  "analysis.message": "訊息 / URL 檢查",
  "analysis.skill": "Skill 稽核",
  "analysis.skill_rejected": "Skill 上傳被拒",
  "analysis.mcp": "MCP 稽核",
  "analysis.sarif": "匯入 SARIF",
  "analysis.exposure_import": "匯入曝險／弱點報告",
  "report.exposure": "產生曝險改善報告",
  "scan.queued": "排入程式碼掃描",
  "scan.finished": "程式碼掃描完成",
  "finding.status": "變更發現事項狀態",
  "decision.record": "記錄人工決策",
  "event.decision": "事件人工決策",
  "events.correlate": "重新關聯分析",
  "ai.explain": "產生 AI 說明",
  "browser.report": "瀏覽器擴充功能回報",
  "device_token.create": "建立裝置權杖",
  "device_token.revoke": "撤銷裝置權杖",
  "federation.round": "企業聯防回合",
  "task.create": "建立改善任務",
  "task.update": "更新改善任務",
  "task.submit_fix": "提交修補／處置說明",
  "task.confirm": "第二人確認處置",
  "task.accept_risk": "接受風險",
  "task.false_positive": "標記為誤報",
  "task.reopen": "重新開啟任務",
};

export const AUDIT_DETAIL_ZH: Record<string, string> = {
  role: "角色",
  via: "方式",
  mfa: "驗證方式",
  recovery_codes_left: "剩餘備用碼",
  other_sessions_revoked: "已登出的其他裝置",
  mfa_disabled: "停用兩步驟驗證",
  email_sha256: "電子郵件雜湊",
  kind: "類型",
  count: "數量",
  status: "狀態",
  participants: "參與企業數",
  label: "名稱",
  outcome: "決策",
  severity: "嚴重度",
  findings: "發現事項數",
  tools: "工具",
  days: "有效天數",
  name: "名稱",
  data_origin: "資料來源",
};
