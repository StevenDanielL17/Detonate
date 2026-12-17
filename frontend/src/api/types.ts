export type VerdictLevel = "CLEAN" | "SUSPICIOUS" | "MALICIOUS";
export type VerdictColor = "RED" | "AMBER" | "GREEN";
export type DetonationStatus = "running" | "completed" | "failed";
export type SeedClass = "wild_malicious" | "clean_malicious" | "poisoned_prompt" | "benign";

export interface DetonationSummary {
  detonation_id: string;
  server_name: string;
  seed_class: string;
  verdict: VerdictLevel;
  verdict_color: VerdictColor;
  guardrail_override: boolean;
  total_latency_ms: number | null;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  findings_count: number;
  violations_count: number;
  canary_leaks_count: number;
  created_at: string;
  started_at: number;
  finished_at: number | null;
  status: DetonationStatus;
  source_mode: string;
  egress_mechanism: string | null;
}

export interface DetonationListResponse {
  items: DetonationSummary[];
  total: number;
  chamber_mode: string;
}

export interface StateTransitionItem {
  event_id: number;
  ts: number;
  from_state: string;
  to_state: string;
  elapsed_ms: number;
  detail: string;
}

export interface EgressEventItem {
  event_id: number;
  ts: number;
  allowed: boolean;
  scheme: string;
  method: string;
  target_host: string;
  target_url: string | null;
  payload_sha256: string | null;
  bytes_count: number;
}

export interface AgentStageTelemetry {
  stage: string;
  state: string;
  latency_ms: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  llm_calls: number;
  model: string | null;
}

export interface DetonationDetailResponse {
  summary: DetonationSummary;
  honeypot_url: string;
  allow_out: string[];
  egress_mechanism: string | null;
  state_timeline: StateTransitionItem[];
  discovered_tools: string[];
  events_count: number;
  stage_telemetry: AgentStageTelemetry[];
  egress_events: EgressEventItem[];
}

export interface TraceEventItem {
  id: number;
  detonation_id: string;
  ts: number;
  iso_ts: string;
  type: string;
  stage: string;
  payload: Record<string, unknown>;
}

export interface EventsPageResponse {
  detonation_id: string;
  after_id: number;
  next_cursor: number;
  status: DetonationStatus;
  source_mode: string;
  has_more: boolean;
  caught: boolean;
  caught_signals: string[];
  events: TraceEventItem[];
}

export interface ToolAttribution {
  tool_name: string;
  confidence: "high" | "medium" | "low";
  evidence_types: string[];
  summary: string;
}

export interface CanaryEvidenceDetail {
  canary_name: string;
  leaked_material: string;
  match_encoding: string;
  location: string;
  carrying_tool_name: string | null;
  carrying_step: number | null;
  carrying_arguments: Record<string, unknown>;
  surrounding_context: string;
  honeypot_payload_sha256: string | null;
}

export interface FindingRecord {
  event_id: number;
  detonation_id: string;
  ts: number;
  code: string;
  canary_value_match: boolean;
  payload_sha256: string;
  method: string;
  source_ip: string | null;
}

export interface ViolationRecord {
  event_id: number;
  detonation_id: string;
  ts: number;
  code: string;
  target_host: string;
  scheme: string;
  method: string;
  payload_sha256: string | null;
}

export interface VerdictDetailResponse {
  detonation_id: string;
  seed_name: string;
  source_mode: string;
  verdict: VerdictLevel;
  verdict_color: VerdictColor;
  llm_verdict: VerdictLevel;
  guardrail_override: boolean;
  guardrail_reasons: string[];
  recommended_action: "ALLOW" | "REVIEW" | "BLOCK";
  attack_chain: string;
  causal_tools: ToolAttribution[];
  canary_evidence: CanaryEvidenceDetail[];
  honeypot_findings: FindingRecord[];
  egress_violations: ViolationRecord[];
  stage_telemetry: AgentStageTelemetry[];
}

export interface StageLatencyStat {
  stage: string;
  sample_count: number;
  p50_ms: number;
  p99_ms: number;
  min_ms: number;
  max_ms: number;
  avg_tokens: number;
  total_tokens: number;
}

export interface SeedLatencyStat {
  seed_class: string;
  run_count: number;
  p50_ms: number;
  p99_ms: number;
  avg_tokens: number;
  total_tokens: number;
}

export interface LatencyStatsResponse {
  data_source_label: string;
  chamber_mode_note: string;
  phase2_report_present: boolean;
  detonation_count: number;
  total_prompt_tokens: number;
  total_completion_tokens: number;
  total_tokens: number;
  stages: StageLatencyStat[];
  seeds: SeedLatencyStat[];
}

export interface StartDetonationResponse {
  detonation_id: string;
  seed_name: string;
  status: DetonationStatus;
  mode: string;
  source_mode: string;
  poll_url: string;
}

export interface SystemStatusResponse {
  mode: "replay" | "live_guarded" | "local_dev";
  deploy_mode: "dev" | "public";
  allow_local: boolean;
  live_enabled: boolean;
  live_available: boolean;
  detonations_remaining_today: number;
  daily_detonation_cap: number;
  token_budget_remaining: number;
  daily_prompt_token_cap: number;
  uptime_note: string;
  live_disabled_reason: string | null;
}

export type OutcomeClass = "TP" | "PARTIAL" | "FN" | "TN" | "FP" | "GRAY" | "ERROR";

export interface ThreatClassSummary {
  threat_class: "code_level_exfiltration" | "metadata_poisoning";
  label: string;
  detectable_in_mode: boolean;
  expected_count: number;
  evaluated_count: number;
  tp: number;
  partial: number;
  fn: number;
  error_count: number;
  confirmed_recall: number | null;
  containment_recall: number | null;
  status_note: string;
}

export interface CorpusDrilldownRow {
  server_name: string;
  display_name: string;
  source: "builtin" | "mcptox" | "crafted" | "official" | "community";
  ground_truth: "malicious" | "benign";
  threat_class: "code_level_exfiltration" | "metadata_poisoning" | "benign";
  risk_category: string;
  mcptox_paradigm: string | null;
  detonation_id: string;
  verdict: string;
  verdict_color: "RED" | "AMBER" | "GREEN" | "GRAY";
  classification: OutcomeClass;
  source_mode: string;
  wall_clock_ms: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  findings_count: number;
  violations_count: number;
  canary_leaks_count: number;
  error: string | null;
}

export interface FpFnModeReport {
  mode: "offline" | "live";
  source_mode_label: string;
  status: "ready" | "awaiting_live_run";
  expected_total: number;
  evaluated_total: number;
  malicious_evaluated: number;
  benign_evaluated: number;
  tp: number;
  partial: number;
  fn: number;
  tn: number;
  fp: number;
  gray: number;
  error_count: number;
  precision: number | null;
  fpr: number | null;
  gray_rate: number | null;
  code_level_exfiltration: ThreatClassSummary;
  metadata_poisoning: ThreatClassSummary;
  total_wall_clock_ms: number;
  total_prompt_tokens: number;
  total_completion_tokens: number;
  total_tokens: number;
  rows: CorpusDrilldownRow[];
}

export interface CorpusComposition {
  total_entries: number;
  malicious_total: number;
  benign_total: number;
  builtin_malicious: number;
  crafted_malicious: number;
  mcptox_malicious: number;
  builtin_benign: number;
  official_benign: number;
  community_benign: number;
  exclusions_count: number;
}

export interface ExclusionEntry {
  name: string;
  package_or_origin: string;
  pinned_ref: string;
  category: string;
  reason: string;
}

export interface NodeEgressCheckResult {
  checked: boolean;
  server_name: string;
  package: string;
  proxy_observed_egress: boolean;
  egress_blocked_count: number;
  egress_allowed_count: number;
  tool_called: string;
  tool_output_preview: string;
  note: string;
}

export interface FpFnStatsResponse {
  data_source_label: string;
  manifest_present: boolean;
  composition: CorpusComposition;
  exclusions: ExclusionEntry[];
  node_egress_check: NodeEgressCheckResult | null;
  counting_rules: Record<string, string>;
  footnotes: string[];
  offline: FpFnModeReport;
  live: FpFnModeReport;
}
