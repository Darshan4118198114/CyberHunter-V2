export type UserRole = "admin" | "analyst" | "threat_hunter" | "viewer";
export type Severity = "low" | "medium" | "high" | "critical";
export type CaseStatus = "open" | "investigating" | "contained" | "closed";
export type EvidenceKind = "indicator" | "log" | "file" | "network_event" | "note";
export type EvidenceStatus = "active" | "superseded" | "retracted";
export type EvidenceRelationshipType =
  | "derived_from"
  | "supports"
  | "contradicts"
  | "duplicates"
  | "references";
export type ObservationType = "indicator" | "behavior" | "identity" | "asset" | "network" | "note";
export type InvestigationStatus = "active" | "paused" | "escalated" | "completed";
export type TelemetrySource =
  | "sysmon"
  | "zeek"
  | "suricata"
  | "windows_event_log"
  | "generic_json"
  | "generic_csv";
export type TelemetryFormat = "json" | "jsonl" | "csv" | "zeek_tsv";
export type IngestionStatus = "queued" | "processing" | "completed" | "failed";
export type RiskLevel = "low" | "medium" | "high" | "critical";
export type IOCType = "ip" | "hash" | "url" | "email" | "registry" | "service" | "domain";
export type ThreatIntelProviderType = "local" | "stix_taxii" | "custom";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  failed_login_attempts: number;
  locked_until: string | null;
  last_login_at: string | null;
  created_at: string;
}

export interface SessionRecord {
  id: string;
  user_id: string;
  user_agent: string | null;
  ip_address: string | null;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface CaseRecord {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: CaseStatus;
  created_by_id: string;
  assigned_to_id: string | null;
  closed_at: string | null;
  closed_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface EvidenceRecord {
  id: string;
  case_id: string;
  kind: EvidenceKind;
  status: EvidenceStatus;
  source: string;
  summary: string;
  content: Record<string, unknown>;
  metadata: Record<string, unknown>;
  tags: string[];
  confidence: number;
  version: number;
  version_group_id: string;
  previous_version_id: string | null;
  observed_at: string | null;
  created_at: string;
  created_by_id: string;
  producer_agent: string | null;
  producer_attribution: "persisted" | "inferred_from_source" | "unknown";
}

/**
 * An auditable attribution for one evidence record. "producer_agent" names the
 * collector or deterministic analysis module that emitted the record; it is
 * intentionally separate from the human user that may have initiated a run.
 */
export interface EvidenceProvenance {
  evidence_id: string;
  producer_agent: string | null;
  producer_attribution: "persisted" | "inferred_from_source" | "unknown";
  source: string;
  summary: string;
  confidence: number;
  observed_at: string | null;
  created_at: string;
  created_by_id: string;
}

export interface CaseDetail extends CaseRecord {
  evidence: EvidenceRecord[];
  investigations: InvestigationRecord[];
}

export interface ObservationRecord {
  id: string;
  case_id: string;
  evidence_id: string | null;
  observation_type: ObservationType;
  value: string;
  source: string;
  observed_at: string;
  metadata: Record<string, unknown>;
  created_by_id: string;
  created_at: string;
}

export interface InvestigationRecord {
  id: string;
  case_id: string;
  title: string;
  hypothesis: string;
  status: InvestigationStatus;
  lead_id: string | null;
  findings: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface EvidenceRelationshipRecord {
  id: string;
  source_evidence_id: string;
  target_evidence_id: string;
  relationship_type: EvidenceRelationshipType;
  rationale: string;
  created_by_id: string;
  created_at: string;
}

export interface IngestionRecord {
  id: string;
  case_id: string | null;
  source_type: TelemetrySource;
  file_format: TelemetryFormat;
  filename: string;
  status: IngestionStatus;
  total_records: number;
  accepted_records: number;
  rejected_records: number;
  errors: Array<Record<string, unknown>>;
  created_by_id: string;
  created_at: string;
  completed_at: string | null;
}

export interface IngestionPlugin {
  name: string;
  source_type: TelemetrySource;
  supported_formats: TelemetryFormat[];
  description: string;
}

export interface DetectionRunRecord {
  id: string;
  case_id: string;
  detection_type: "behavior" | "rule" | "correlation";
  risk_level: RiskLevel;
  risk_score: number;
  summary: string;
  supporting_evidence_ids: string[];
  generated_observation_ids: string[];
  generated_investigation_id: string | null;
  created_by_id: string;
  created_at: string;
}

export interface DetectionResult {
  detection_run: DetectionRunRecord;
  observations: ObservationRecord[];
  investigation: InvestigationRecord | null;
  supporting_evidence_ids: string[];
  explanation: string;
}

export interface TimelineEvent {
  event_type: string;
  occurred_at: string;
  title: string;
  detail: string;
  evidence_ids: string[];
  metadata: Record<string, unknown>;
}

export interface RiskScore {
  case_id: string;
  risk_score: number;
  risk_level: RiskLevel;
  factors: string[];
  supporting_evidence_ids: string[];
}

export interface EvidenceCorrelation {
  observable: string;
  value: string;
  evidence_ids: string[];
  explanation: string;
}

export interface GraphNode {
  id: string;
  label: string;
  type: string;
  properties: Record<string, unknown>;
}

export interface GraphRelationship {
  id: string;
  source: string;
  target: string;
  type: string;
  properties: Record<string, unknown>;
}

export interface GraphResult {
  nodes: GraphNode[];
  relationships: GraphRelationship[];
  truncated?: boolean;
  total_nodes?: number | null;
  total_relationships?: number | null;
}

export interface InsightScoreFactor {
  label: string;
  contribution: number;
  detail: string;
  evidence_ids: string[];
}

export type AgentConsensusVerdict = "agree" | "review" | "insufficient_data";

export interface AgentConsensusMember {
  agent_name: string;
  verdict: AgentConsensusVerdict;
  confidence: number;
  rationale: string;
  evidence_ids: string[];
}

export interface AgentConsensus {
  proposition: string;
  agreeing_agents: number;
  total_agents: number;
  percentage: number;
  agents: AgentConsensusMember[];
}

export interface CaseMitreTechnique {
  technique_id: string;
  name: string;
  tactic: string;
  description: string;
  evidence_ids: string[];
  observation_ids: string[];
  confidence: number;
  rationale: string;
}

export interface EvidenceChainStep {
  step: number;
  title: string;
  description: string;
  agent_name: string;
  evidence_ids: string[];
  observation_ids: string[];
}

export interface InsightMethodology {
  version: string;
  description: string;
  data_freshness: string | null;
}

/** A source-backed, deterministic investigation readout for one case. */
export interface CaseInsights {
  case_id: string;
  generated_at: string;
  confidence_score: number;
  confidence_label: string;
  confidence_factors: InsightScoreFactor[];
  threat_score: number;
  threat_level: RiskLevel;
  threat_factors: string[];
  agent_consensus: AgentConsensus;
  mitre_techniques: CaseMitreTechnique[];
  timeline: TimelineEvent[];
  evidence_provenance: EvidenceProvenance[];
  reasoning_trace: EvidenceChainStep[];
  knowledge_graph: GraphResult;
  methodology: InsightMethodology;
}

export interface CampaignRecord {
  campaign_key: string;
  observable_type: string;
  observable_value: string;
  case_ids: string[];
  evidence_ids: string[];
  description: string;
}

export interface IOCRecord {
  id: string;
  ioc_type: IOCType;
  value: string;
  normalized_value: string;
  source: string;
  confidence: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  context: Record<string, unknown>;
  evidence_id: string | null;
  case_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface MitreTechnique {
  technique_id: string;
  name: string;
  tactic: string;
  description: string;
}

export interface MitreMatrixCell {
  tactic: string;
  techniques: MitreTechnique[];
}

export interface AffectedAsset {
  asset_type: string;
  value: string;
  case_ids: string[];
  risk: string;
  supporting_ioc_ids: string[];
}

export interface ThreatIntelPlugin {
  name: string;
  provider_type: ThreatIntelProviderType;
  description: string;
}

export interface EvidenceCitation {
  evidence_id: string;
  summary: string;
  source: string;
  confidence: number;
}

export interface InvestigationSummary {
  case_id: string;
  investigation_id: string | null;
  title: string;
  executive_summary: string;
  risk_level: RiskLevel;
  risk_score: number;
  key_observations: string[];
  supporting_evidence: EvidenceCitation[];
  generated_at: string;
}

export interface SuspiciousActivityExplanation {
  case_id: string;
  explanation: string;
  reasoning_steps: string[];
  supporting_evidence: EvidenceCitation[];
}

export interface InvestigationPathSuggestion {
  title: string;
  rationale: string;
  supporting_evidence_ids: string[];
  analyst_actions: string[];
}

export interface NextStepPrediction {
  predicted_step: string;
  confidence: number;
  reasoning: string;
  supporting_evidence: EvidenceCitation[];
}

export type DefensiveAction =
  | "isolate_endpoint"
  | "block_ip_or_domain"
  | "disable_account"
  | "quarantine_file";

export interface DefensiveRecommendation {
  action: DefensiveAction;
  target: string;
  priority: string;
  reasoning: string;
  supporting_evidence: EvidenceCitation[];
  requires_human_approval: boolean;
}

export interface AttackDnaMatch {
  historical_case_id: string;
  historical_case_title: string;
  similarity_score: number;
  shared_observables: Record<string, string>;
  shared_tags: string[];
  supporting_evidence_ids: string[];
  explanation: string;
}

export interface AdvancedSearchHit {
  index: string;
  id: string;
  score: number;
  title: string;
  excerpt: string;
  case_id: string | null;
  source: Record<string, unknown>;
}

export interface AdvancedSearchResponse {
  query: string;
  backend: string;
  hits: AdvancedSearchHit[];
}

export interface PluginRecord {
  name: string;
  category: string;
  description: string;
  status: string;
  capabilities: string[];
}

export interface RuntimeConfiguration {
  app_name: string;
  environment: string;
  rate_limit_requests: number;
  rate_limit_window_seconds: number;
  global_rate_limit_requests: number;
  global_rate_limit_window_seconds: number;
  cache_ttl_seconds: number;
  max_upload_bytes: number;
  integrations: Record<string, string>;
  security: Record<string, unknown>;
}

export interface RoleDashboard {
  role: UserRole;
  generated_at: string;
  metrics: Array<{ label: string; value: number | string; detail: string }>;
  work_queue: Array<Record<string, unknown>>;
}

export interface AuditEvent {
  id: string;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  request_id: string | null;
  ip_address: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ProblemDetails {
  title: string;
  status: number;
  detail: string;
  errors?: Array<{ location: Array<string | number>; message: string }>;
}

export type PortProtocol = "tcp" | "udp";
export type PortState = "listening" | "bound" | "closed" | "unknown";
export type ExposureLevel =
  | "listening"
  | "locally_accessible"
  | "network_accessible"
  | "internet_exposed"
  | "unknown";
export type BaselineStatus =
  | "approved"
  | "expected"
  | "unexpected"
  | "violation"
  | "unclassified";
export type PortEventType =
  | "port_opened"
  | "port_closed"
  | "service_changed"
  | "process_changed"
  | "binding_changed"
  | "exposure_changed"
  | "baseline_violation";
export type PortAlertType =
  | "new_port_detected"
  | "unexpected_service_detected"
  | "suspicious_process_listening"
  | "sensitive_port_exposed"
  | "binding_changed"
  | "service_changed"
  | "baseline_violation";
export type ServiceConfidence = "confirmed" | "probable" | "unknown";

export interface HostRecord {
  id: string;
  hostname: string;
  os_type: string;
  os_release: string;
  ip_addresses: string[];
  agent_version: string;
  role: string | null;
  metadata: Record<string, unknown>;
  last_seen_at: string;
  created_at: string;
}

export interface PortObservationRecord {
  id: string;
  host_id: string;
  protocol: PortProtocol;
  address: string;
  port: number;
  ip_version: number;
  state: PortState;
  process_id: number | null;
  process_name: string;
  executable_path: string | null;
  process_user: string | null;
  parent_process: string | null;
  service_name: string;
  service_confidence: ServiceConfidence;
  service_version: string | null;
  exposure: ExposureLevel;
  risk_level: RiskLevel;
  risk_score: number;
  risk_reasons: string[];
  baseline_status: BaselineStatus;
  is_active: boolean;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface PortBaselineRecord {
  id: string;
  host_id: string | null;
  role: string | null;
  protocol: PortProtocol;
  port: number;
  address_pattern: string | null;
  process_name_pattern: string | null;
  service_name: string | null;
  is_allowed: boolean;
  description: string;
  expires_at: string | null;
  created_by_id: string | null;
  created_at: string;
}

export interface PortEventRecord {
  id: string;
  host_id: string;
  event_type: PortEventType;
  protocol: PortProtocol;
  port: number;
  address: string;
  process_name: string;
  process_id: number | null;
  service_name: string;
  severity: Severity;
  risk_score: number;
  old_value: Record<string, unknown> | null;
  new_value: Record<string, unknown> | null;
  details: Record<string, unknown>;
  event_time: string;
  created_at: string;
}

export interface PortAlertRecord {
  id: string;
  host_id: string;
  event_id: string | null;
  alert_type: PortAlertType;
  severity: Severity;
  title: string;
  description: string;
  is_acknowledged: boolean;
  acknowledged_by_id: string | null;
  acknowledged_at: string | null;
  created_at: string;
}

export interface PortOverviewMetrics {
  total_hosts: number;
  total_listening_ports: number;
  tcp_ports: number;
  udp_ports: number;
  new_ports_24h: number;
  unexpected_ports: number;
  high_risk_ports: number;
  critical_risk_ports: number;
  unknown_services: number;
  unacknowledged_alerts: number;
}

export interface PortScanResult {
  host_id: string;
  hostname: string;
  scanned_sockets_count: number;
  active_ports_count: number;
  new_ports_detected: number;
  closed_ports_detected: number;
  alerts_generated: number;
  ports: PortObservationRecord[];
}

