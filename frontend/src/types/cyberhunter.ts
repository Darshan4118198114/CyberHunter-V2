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
  | "linux_auth"
  | "firewall"
  | "dns"
  | "endpoint_telemetry"
  | "generic_json"
  | "generic_csv";
export type TelemetryFormat = "json" | "jsonl" | "csv" | "zeek_tsv" | "syslog";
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

// ---------------------------------------------------------------------------
// Enterprise SOC Types
// ---------------------------------------------------------------------------

export type DataEnvironment = "live" | "historical" | "simulated" | "test";
export type EventClassification =
  | "observed_event"
  | "suspicious_activity"
  | "potential_attack"
  | "confirmed_incident";
export type AttackCategory =
  | "brute_force"
  | "port_scan"
  | "network_recon"
  | "malware_activity"
  | "suspicious_process"
  | "c2_indicator"
  | "dns_tunneling"
  | "lateral_movement"
  | "privilege_escalation"
  | "suspicious_auth"
  | "data_exfiltration"
  | "ransomware"
  | "web_attack"
  | "phishing"
  | "port_anomaly"
  | "behavioral_anomaly"
  | "other";
export type IncidentStatus = "new" | "investigating" | "contained" | "resolved" | "false_positive";
export type ResponseActionStatus =
  | "pending_approval"
  | "approved"
  | "rejected"
  | "executing"
  | "executed"
  | "failed"
  | "rolled_back"
  | "cancelled";
export type ResponseActionType =
  | "block_ip"
  | "block_domain"
  | "disable_session"
  | "isolate_endpoint"
  | "create_firewall_rule"
  | "trigger_notification"
  | "collect_forensics"
  | "escalate_incident"
  | "quarantine_file"
  | "disable_account";
export type ThreatIntelVerdict = "benign" | "suspicious" | "malicious" | "unknown" | "unavailable";

export interface RiskFactorBreakdown {
  factor: string;
  weight: number;
  detail: string;
  reliability: number;
}

export interface SecurityEventRecord {
  id: string;
  event_fingerprint: string;
  case_id: string | null;
  incident_id: string | null;
  evidence_id: string | null;
  environment: DataEnvironment;
  classification: EventClassification;
  attack_category: AttackCategory;
  source_type: TelemetrySource;
  detection_source: string;
  timestamp: string;
  src_ip: string | null;
  dest_ip: string | null;
  src_port: number | null;
  dest_port: number | null;
  protocol: string | null;
  hostname: string | null;
  username: string | null;
  process_name: string | null;
  domain: string | null;
  file_hash: string | null;
  mitre_technique_id: string | null;
  mitre_tactic: string | null;
  severity: Severity;
  confidence: number;
  risk_score: number;
  risk_explanation: RiskFactorBreakdown[];
  evidence_summary: string;
  raw_payload: Record<string, unknown>;
  normalized_observables: Record<string, unknown>;
  response_status: string;
  rule_id: string | null;
  created_at: string;
}

export interface IncidentRecord {
  id: string;
  incident_key: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  environment: DataEnvironment;
  case_id: string | null;
  first_observed_at: string;
  last_observed_at: string;
  affected_assets: Array<Record<string, unknown>>;
  related_alert_ids: string[];
  evidence_ids: string[];
  mitre_techniques: string[];
  risk_score: number;
  confidence: number;
  assigned_to_id: string | null;
  investigation_notes: Array<{
    author_id: string;
    author_name: string;
    note: string;
    created_at: string;
  }>;
  response_actions_summary: Array<Record<string, unknown>>;
  resolution_details: string | null;
  resolved_at: string | null;
  created_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends IncidentRecord {
  security_events: SecurityEventRecord[];
  response_actions: ResponseActionRecord[];
}

export interface ResponseActionRecord {
  id: string;
  incident_id: string | null;
  case_id: string | null;
  security_event_id: string | null;
  action_type: ResponseActionType;
  target: string;
  parameters: Record<string, unknown>;
  rationale: string;
  status: ResponseActionStatus;
  requires_approval: boolean;
  integration_adapter: string;
  execution_mode: string;
  execution_result: Record<string, unknown>;
  rollback_payload: Record<string, unknown>;
  requested_by_id: string;
  approved_by_id: string | null;
  executed_by_id: string | null;
  requested_at: string;
  approved_at: string | null;
  executed_at: string | null;
  rolled_back_at: string | null;
  error_message: string | null;
}

export interface ResponseControlState {
  emergency_stop_active: boolean;
  reason: string | null;
  updated_at: string;
  integrations_configured: Record<string, boolean>;
}

export interface TelemetrySourceHealth {
  source_name: string;
  status: string;
  last_ingestion_at: string | null;
  last_latency_ms: number | null;
  events_ingested: number;
  error_count: number;
  last_error: string | null;
}

export interface CommandCentrePosture {
  generated_at: string;
  security_posture: string;
  posture_score: number;
  active_incidents: number;
  critical_alerts: number;
  high_alerts: number;
  monitored_endpoints: number;
  total_security_events: number;
  blocked_connections: number;
  unresolved_investigations: number;
  pending_response_approvals: number;
  emergency_stop_active: boolean;
  environment_breakdown: Record<string, number>;
  classification_breakdown: Record<string, number>;
  attack_category_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  detection_engine_health: string;
  source_health: TelemetrySourceHealth[];
  recent_incidents: IncidentRecord[];
  recent_threat_intel_updates: Array<{
    ioc_type: string;
    value: string;
    provider: string;
    verdict: string;
    confidence: number;
    fetched_at: string;
  }>;
}

export interface ThreatIntelPluginStatus {
  name: string;
  provider_type: string;
  description: string;
  configured: boolean;
  source_reliability: number;
}

export interface ThreatIntelProviderResult {
  provider: string;
  provider_type: string;
  verdict: ThreatIntelVerdict;
  confidence: number;
  source_reliability: number;
  status: string;
  attributes: Record<string, unknown>;
  fetched_at: string;
  expires_at: string;
  is_fresh: boolean;
}

export interface ThreatIntelEnrichmentResult {
  ioc_type: IOCType;
  normalized_value: string;
  aggregated_verdict: ThreatIntelVerdict;
  aggregated_confidence: number;
  source_reliability: number;
  provider_results: ThreatIntelProviderResult[];
}

export interface ThreatIntelCacheRecord {
  id: string;
  ioc_type: IOCType;
  normalized_value: string;
  provider: string;
  verdict: ThreatIntelVerdict;
  confidence: number;
  source_reliability: number;
  attributes: Record<string, unknown>;
  fetched_at: string;
  expires_at: string;
  is_fresh: boolean;
}

export interface MitreCoverageItem {
  technique_id: string;
  name: string;
  tactic: string;
  description: string;
  detection_rules: string[];
  event_hits: number;
  observation_hits: number;
  covered: boolean;
}

export interface MitreCoverageReport {
  total_techniques: number;
  covered_techniques: number;
  coverage_percentage: number;
  detection_gaps: string[];
  items: MitreCoverageItem[];
}

export interface HuntResult {
  total_matches: number;
  security_events: SecurityEventRecord[];
  related_iocs: Array<Record<string, unknown>>;
  related_incidents: Array<Record<string, unknown>>;
  correlated_entities: Array<{ entity_type: string; value: string; event_count: number }>;
}

export interface SavedHuntQueryRecord {
  id: string;
  name: string;
  description: string;
  query_params: Record<string, unknown>;
  is_shared: boolean;
  created_by_id: string;
  created_at: string;
}

export interface SocTimelineItem {
  id: string;
  stream: string;
  occurred_at: string;
  title: string;
  detail: string;
  severity: string;
  classification: string;
  mitre_technique_id: string | null;
  source: string;
  environment: string;
}

export interface ThreatClusterCandidate {
  cluster_id: string;
  cluster_name: string;
  probability: number;
  confidence_level: string;
  supporting_evidence: string[];
  contradictory_evidence: string[];
  ttp_overlaps: string[];
  ioc_overlaps: string[];
  temporal_alignment: string;
  source_reliability: number;
}

export interface ProbabilisticAttribution {
  scope_type: string;
  scope_id: string;
  methodology: string;
  uncertainty_notice: string;
  candidates: ThreatClusterCandidate[];
  alternative_explanations: string[];
  generated_at: string;
}

export interface DevelopingThreatChain {
  chain_id: string;
  target_entity: string;
  stages_observed: string[];
  mitre_techniques: string[];
  cumulative_risk_score: number;
  risk_level: RiskLevel;
  confidence: number;
  explanation: string;
  supporting_event_ids: string[];
  recommended_actions: Array<{
    action_type: ResponseActionType;
    target: string;
    rationale: string;
    requires_approval: boolean;
  }>;
}

export interface ProactiveThreatAssessment {
  generated_at: string;
  overall_posture: string;
  active_chains: DevelopingThreatChain[];
  anomalies: Array<{
    anomaly_type: string;
    entity: string;
    detail: string;
    severity: string;
  }>;
  preventive_recommendations: Array<Record<string, unknown>>;
}

export interface ForensicIntegrityRecord {
  evidence_id: string;
  case_id: string;
  summary: string;
  source: string;
  stored_sha256: string | null;
  computed_sha256: string;
  integrity_status: string;
  observed_at: string | null;
  created_at: string;
  producer_agent: string | null;
  access_audit_count: number;
}

