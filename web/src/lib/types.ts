export type Severity = "none" | "low" | "medium" | "high" | "critical";

export interface LogEvent {
  timestamp: string;
  source: "auth" | "network" | "sysmon";
  host: string;
  event: string;
  user?: string;
  src_ip?: string;
  dst_ip?: string;
  dst_port?: number;
  status?: string;
  bytes_out?: number;
  process?: string;
  pid?: number;
  command_line?: string;
}

export interface Anomaly {
  anomaly_id: string;
  kind: string;
  description: string;
  entity: string;
  host?: string | null;
  first_seen: string;
  last_seen: string;
  score: number;
  evidence: Record<string, unknown>;
}

export interface Technique { technique_id: string; name: string; tactic: string; rationale: string; }

export interface ThreatReport {
  is_threat: boolean;
  severity: Severity;
  confidence: number;
  title: string;
  narrative: string;
  kill_chain_stage: string;
  techniques: Technique[];
  affected_entities: string[];
  false_positive_notes: string;
}

export interface Step { step: number; action: string; target: string; reason: string; host?: string | null; reversible: boolean; }
export interface ResponsePlan { summary: string; steps: Step[]; requires_human_approval: boolean; rollback_notes: string; }
export interface ActionResult { step: number; action: string; target: string; status: string; detail: string; }

export interface RunState {
  anomalies?: Anomaly[];
  metrics?: Record<string, unknown>;
  threat_report?: ThreatReport | null;
  response_plan?: ResponsePlan | null;
  action_results?: ActionResult[];
  approved?: boolean;
  verdict?: string;
  llm_preview?: string;
  privacy_stats?: Record<string, number>;
  audit_log?: string[];
}

export interface Scenario { id: string; title: string; summary: string; }
export interface Status { llm: string; provider: string; pii_redaction: boolean; dry_run: boolean; scenarios: Scenario[]; }

export const DISRUPTIVE = new Set(["isolate_host", "disable_user", "revoke_token"]);

export const ACTION_LABEL: Record<string, string> = {
  block_ip: "Block internet address",
  isolate_host: "Cut device off the network",
  kill_process: "Stop the program",
  disable_user: "Switch off the login",
  revoke_token: "Revoke access token",
  add_watchlist: "Watch closely",
};

export const KIND_LABEL: Record<string, string> = {
  failed_login_spike: "Burst of failed logins",
  success_after_failures: "Login succeeded after guessing",
  unknown_source_ip: "Login from a new place",
  off_hours_activity: "Activity outside working hours",
  exfil_volume: "Unusually large upload",
  beaconing: "Device phoning home",
  non_standard_port: "Unusual network port",
  internal_scan: "Probing other computers",
  suspicious_process: "Risky program started",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  none: "text-vital", low: "text-vital", medium: "text-warn", high: "text-alarm", critical: "text-alarm",
};
