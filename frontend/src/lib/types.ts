export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Origin = "authorized_real" | "synthetic" | "fixture" | "demo";

export interface Me {
  user: { id: string; email: string; display_name: string; mfa_enabled: boolean };
  tenant: { id: string; name: string; data_origin: Origin };
  role: "owner" | "admin" | "analyst" | "viewer";
  tenants: { id: string; name: string; role: string }[];
}

export interface Asset {
  id: string;
  type: string;
  name: string;
  description: string;
  criticality: number;
  exposure: "internet" | "internal" | "unknown";
  owner: string;
  authorized: boolean;
  authorized_at: string | null;
  authorization_scope: string;
  authorization_targets?: string;
  workspace_path: string;
  data_origin: Origin;
  created_at: string;
}

export interface FindingBrief {
  id: string;
  title: string;
  severity: Severity;
  confidence: string;
  status: string;
  rule_id: string;
  source_module: string;
  category: string;
  rank_key: string;
  priority: string;
  asset_id: string | null;
  data_origin: Origin;
  federation_flag: boolean;
  created_at: string;
  analysis_id: string | null;
}

export interface EvidenceItem {
  id: string;
  observation: "fact" | "inference" | "unknown";
  observation_zh: string;
  source_type: string;
  tool: string;
  tool_version: string;
  rule_id: string;
  location: string;
  content_sha256: string;
  excerpt: string;
  detail: string;
  data_origin: Origin;
  collected_at: string;
}

export interface FindingDetail extends FindingBrief {
  description: string;
  recommendation: string;
  exposure: string;
  rank_reasons: string[];
  asset: { id: string; name: string; criticality: number; exposure: string } | null;
  evidence: EvidenceItem[];
  decisions: {
    id: string;
    recommendation: string;
    outcome: string;
    rationale: string;
    decided_by: string;
    created_at: string;
  }[];
  explanation: { provider: string; model: string; content: Explanation; created_at: string } | null;
  graph: {
    src_type: string;
    src_id: string;
    dst_type: string;
    dst_id: string;
    relation: string;
    observation: string;
  }[];
}

export interface Explanation {
  summary: string;
  why_it_matters: string;
  evidence_refs: string[];
  recommended_actions: string[];
  questions_to_confirm: string[];
  limitations: string[];
}

export interface Analysis {
  id: string;
  kind: string;
  title: string;
  status: string;
  summary: { level: string; finding_count: number; limitations: string[]; tool_status?: Record<string, ToolStatus> };
  input_meta: Record<string, unknown>;
  asset_id: string | null;
  input_sha256: string;
  data_origin: Origin;
  created_at: string;
  findings?: FindingBrief[];
  job?: { id: string; status: string; tool_status: Record<string, ToolStatus>; error: string; tools: string[] };
}

export interface ToolStatus {
  name: string;
  available: boolean;
  version: string;
  reason: string;
  state: string;
  result_count: number;
}
