import { api } from "./client";
import type {
  CaseDetail,
  CaseInsights,
  CaseRecord,
  CaseStatus,
  AffectedAsset,
  AdvancedSearchResponse,
  AttackDnaMatch,
  CampaignRecord,
  DefensiveRecommendation,
  EvidenceKind,
  EvidenceRelationshipRecord,
  EvidenceRelationshipType,
  EvidenceRecord,
  EvidenceStatus,
  GraphResult,
  IOCRecord,
  IOCType,
  DetectionResult,
  EvidenceCorrelation,
  InvestigationRecord,
  InvestigationStatus,
  InvestigationPathSuggestion,
  InvestigationSummary,
  IngestionPlugin,
  IngestionRecord,
  ObservationRecord,
  ObservationType,
  RiskScore,
  Severity,
  SessionRecord,
  TelemetryFormat,
  TelemetrySource,
  ThreatIntelPlugin,
  TimelineEvent,
  MitreMatrixCell,
  NextStepPrediction,
  PluginRecord,
  RoleDashboard,
  RuntimeConfiguration,
  SuspiciousActivityExplanation,
  User,
  BaselineStatus,
  ExposureLevel,
  HostRecord,
  PortAlertRecord,
  PortBaselineRecord,
  PortEventRecord,
  PortObservationRecord,
  PortOverviewMetrics,
  PortProtocol,
  PortScanResult,
  RiskLevel
} from "../types/cyberhunter";


export interface LoginInput {
  email: string;
  password: string;
}

export interface AuthSession {
  token: string;
  refreshToken: string;
  sessionId: string;
  user: User;
}

export interface RegisterInput {
  email: string;
  full_name: string;
  password: string;
}

export interface UserInput extends RegisterInput {
  role: User["role"];
}

export interface UserUpdateInput {
  full_name?: string;
  role?: User["role"];
  is_active?: boolean;
}

export interface CaseInput {
  title: string;
  description: string;
  severity: Severity;
}

export interface CaseUpdateInput {
  title?: string;
  description?: string;
  severity?: Severity;
  status?: CaseStatus;
}

export interface EvidenceInput {
  kind: EvidenceKind;
  source: string;
  summary: string;
  confidence: number;
  content: Record<string, unknown>;
  metadata: Record<string, unknown>;
  tags: string[];
  observed_at?: string | null;
}

export interface EvidenceSearchInput {
  caseId?: string;
  query?: string;
  kind?: EvidenceKind;
  status?: EvidenceStatus;
  tag?: string;
  minConfidence?: number;
}

export interface EvidenceVersionInput extends EvidenceInput {
  change_summary: string;
}

export interface RelationshipInput {
  target_evidence_id: string;
  relationship_type: EvidenceRelationshipType;
  rationale: string;
}

export interface ObservationInput {
  evidence_id?: string | null;
  observation_type: ObservationType;
  value: string;
  source: string;
  observed_at: string;
  metadata: Record<string, unknown>;
}

export interface InvestigationInput {
  title: string;
  hypothesis: string;
  lead_id?: string | null;
  findings: Record<string, unknown>;
}

export interface InvestigationUpdateInput {
  title?: string;
  hypothesis?: string;
  status?: InvestigationStatus;
  lead_id?: string | null;
  findings?: Record<string, unknown>;
}

export interface UploadTelemetryInput {
  file: File;
  sourceType: TelemetrySource;
  fileFormat: TelemetryFormat;
  caseId?: string | null;
  processNow?: boolean;
}

export async function register(input: RegisterInput): Promise<User> {
  const response = await api.post<User>("/auth/register", input);
  return response.data;
}

export async function login(input: LoginInput): Promise<AuthSession> {
  const form = new URLSearchParams();
  form.set("username", input.email);
  form.set("password", input.password);
  const tokenResponse = await api.post<{
    access_token: string;
    refresh_token: string;
    session_id: string;
  }>("/auth/login", form, {
    headers: { "Content-Type": "application/x-www-form-urlencoded" }
  });
  const token = tokenResponse.data.access_token;
  const userResponse = await api.get<User>("/auth/me", {
    headers: { Authorization: `Bearer ${token}` }
  });
  return {
    token,
    refreshToken: tokenResponse.data.refresh_token,
    sessionId: tokenResponse.data.session_id,
    user: userResponse.data
  };
}

export async function getMe(): Promise<User> {
  const response = await api.get<User>("/auth/me");
  return response.data;
}

export async function logout(refreshToken: string): Promise<void> {
  await api.post("/auth/logout", { refresh_token: refreshToken });
}

export async function updateProfile(fullName: string): Promise<User> {
  const response = await api.patch<User>("/auth/me", { full_name: fullName });
  return response.data;
}

export async function listSessions(): Promise<SessionRecord[]> {
  const response = await api.get<SessionRecord[]>("/auth/sessions");
  return response.data;
}

export async function requestPasswordReset(email: string): Promise<{ message: string; reset_token?: string }> {
  const response = await api.post<{ message: string; reset_token?: string }>(
    "/auth/password-reset/request",
    { email }
  );
  return response.data;
}

export async function confirmPasswordReset(token: string, newPassword: string): Promise<void> {
  await api.post("/auth/password-reset/confirm", {
    token,
    new_password: newPassword
  });
}

export async function listUsers(): Promise<User[]> {
  const response = await api.get<User[]>("/users");
  return response.data;
}

export async function createUser(input: UserInput): Promise<User> {
  const response = await api.post<User>("/users", input);
  return response.data;
}

export async function updateUser(userId: string, input: UserUpdateInput): Promise<User> {
  const response = await api.patch<User>(`/users/${userId}`, input);
  return response.data;
}

export async function unlockUser(userId: string): Promise<User> {
  const response = await api.post<User>(`/users/${userId}/unlock`);
  return response.data;
}

export async function listCases(): Promise<CaseRecord[]> {
  const response = await api.get<CaseRecord[]>("/cases");
  return response.data;
}

export async function createCase(input: CaseInput): Promise<CaseRecord> {
  const response = await api.post<CaseRecord>("/cases", input);
  return response.data;
}

export async function getCase(caseId: string): Promise<CaseDetail> {
  const response = await api.get<CaseDetail>(`/cases/${caseId}`);
  return response.data;
}

export async function updateCase(caseId: string, input: CaseUpdateInput): Promise<CaseRecord> {
  const response = await api.patch<CaseRecord>(`/cases/${caseId}`, input);
  return response.data;
}

export async function assignCase(caseId: string, assignedToId: string): Promise<CaseRecord> {
  const response = await api.post<CaseRecord>(`/cases/${caseId}/assign`, {
    assigned_to_id: assignedToId
  });
  return response.data;
}

export async function closeCase(caseId: string, summary: string): Promise<CaseRecord> {
  const response = await api.post<CaseRecord>(`/cases/${caseId}/close`, { summary });
  return response.data;
}

export async function addEvidence(caseId: string, input: EvidenceInput): Promise<EvidenceRecord> {
  const response = await api.post<EvidenceRecord>(`/cases/${caseId}/evidence`, input);
  return response.data;
}

export async function searchEvidence(input: EvidenceSearchInput = {}): Promise<EvidenceRecord[]> {
  const response = await api.get<EvidenceRecord[]>("/evidence", {
    params: {
      case_id: input.caseId,
      query: input.query || undefined,
      kind: input.kind,
      status: input.status,
      tag: input.tag || undefined,
      min_confidence: input.minConfidence
    }
  });
  return response.data;
}

export async function getEvidence(evidenceId: string): Promise<EvidenceRecord> {
  const response = await api.get<EvidenceRecord>(`/evidence/${evidenceId}`);
  return response.data;
}

export async function createEvidenceVersion(
  evidenceId: string,
  input: EvidenceVersionInput
): Promise<EvidenceRecord> {
  const response = await api.post<EvidenceRecord>(`/evidence/${evidenceId}/versions`, input);
  return response.data;
}

export async function createEvidenceRelationship(
  evidenceId: string,
  input: RelationshipInput
): Promise<EvidenceRelationshipRecord> {
  const response = await api.post<EvidenceRelationshipRecord>(
    `/evidence/${evidenceId}/relationships`,
    input
  );
  return response.data;
}

export async function addObservation(
  caseId: string,
  input: ObservationInput
): Promise<ObservationRecord> {
  const response = await api.post<ObservationRecord>(`/cases/${caseId}/observations`, input);
  return response.data;
}

export async function createInvestigation(
  caseId: string,
  input: InvestigationInput
): Promise<InvestigationRecord> {
  const response = await api.post<InvestigationRecord>(`/cases/${caseId}/investigations`, input);
  return response.data;
}

export async function updateInvestigation(
  investigationId: string,
  input: InvestigationUpdateInput
): Promise<InvestigationRecord> {
  const response = await api.patch<InvestigationRecord>(
    `/cases/investigations/${investigationId}`,
    input
  );
  return response.data;
}

export async function listIngestionPlugins(): Promise<IngestionPlugin[]> {
  const response = await api.get<IngestionPlugin[]>("/ingestion/plugins");
  return response.data;
}

export async function listIngestions(): Promise<IngestionRecord[]> {
  const response = await api.get<IngestionRecord[]>("/ingestion");
  return response.data;
}

export async function uploadTelemetry(input: UploadTelemetryInput): Promise<IngestionRecord> {
  const form = new FormData();
  form.set("file", input.file);
  form.set("source_type", input.sourceType);
  form.set("file_format", input.fileFormat);
  form.set("process_now", String(input.processNow ?? false));
  if (input.caseId) {
    form.set("case_id", input.caseId);
  }
  const response = await api.post<IngestionRecord>("/ingestion/upload", form);
  return response.data;
}

export async function runDetection(caseId: string): Promise<DetectionResult> {
  const response = await api.post<DetectionResult>("/detection/run", { case_id: caseId });
  return response.data;
}

export async function listObservations(caseId?: string): Promise<ObservationRecord[]> {
  const response = await api.get<ObservationRecord[]>("/detection/observations", {
    params: { case_id: caseId }
  });
  return response.data;
}

export async function getDetectionTimeline(caseId: string): Promise<TimelineEvent[]> {
  const response = await api.get<TimelineEvent[]>(`/detection/cases/${caseId}/timeline`);
  return response.data;
}

export async function getRiskScore(caseId: string): Promise<RiskScore> {
  const response = await api.get<RiskScore>(`/detection/cases/${caseId}/risk`);
  return response.data;
}

export async function getEvidenceCorrelations(caseId: string): Promise<EvidenceCorrelation[]> {
  const response = await api.get<EvidenceCorrelation[]>(
    `/detection/cases/${caseId}/correlations`
  );
  return response.data;
}

export async function getCaseInsights(caseId: string): Promise<CaseInsights> {
  const response = await api.get<CaseInsights>(`/insights/cases/${caseId}`);
  return response.data;
}

export async function syncCaseGraph(caseId: string): Promise<void> {
  await api.post(`/graph/sync/cases/${caseId}`);
}

export async function getCaseGraph(caseId: string): Promise<GraphResult> {
  const response = await api.get<GraphResult>(`/graph/cases/${caseId}`);
  return response.data;
}

export async function searchGraph(query: string): Promise<GraphResult> {
  const response = await api.get<GraphResult>("/graph/search", { params: { query } });
  return response.data;
}

export async function listCampaigns(): Promise<CampaignRecord[]> {
  const response = await api.get<CampaignRecord[]>("/graph/campaigns");
  return response.data;
}

export async function extractCaseIocs(caseId: string): Promise<{ extracted_iocs: IOCRecord[] }> {
  const response = await api.post<{ extracted_iocs: IOCRecord[] }>(
    `/intelligence/extract/cases/${caseId}`
  );
  return response.data;
}

export async function listIocs(input: { iocType?: IOCType; query?: string } = {}): Promise<IOCRecord[]> {
  const response = await api.get<IOCRecord[]>("/intelligence/iocs", {
    params: { ioc_type: input.iocType, query: input.query || undefined }
  });
  return response.data;
}

export async function mapMitre(caseId?: string): Promise<{ mapped_observations: number }> {
  const response = await api.post<{ mapped_observations: number }>("/intelligence/mitre/map", null, {
    params: { case_id: caseId }
  });
  return response.data;
}

export async function getMitreMatrix(): Promise<MitreMatrixCell[]> {
  const response = await api.get<MitreMatrixCell[]>("/intelligence/mitre/matrix");
  return response.data;
}

export async function listAffectedAssets(): Promise<AffectedAsset[]> {
  const response = await api.get<AffectedAsset[]>("/intelligence/assets");
  return response.data;
}

export async function listThreatIntelPlugins(): Promise<ThreatIntelPlugin[]> {
  const response = await api.get<ThreatIntelPlugin[]>("/intelligence/plugins");
  return response.data;
}

export async function summarizeCase(caseId: string): Promise<InvestigationSummary> {
  const response = await api.get<InvestigationSummary>(`/assistant/cases/${caseId}/summary`);
  return response.data;
}

export async function explainCase(caseId: string): Promise<SuspiciousActivityExplanation> {
  const response = await api.get<SuspiciousActivityExplanation>(
    `/assistant/cases/${caseId}/explain`
  );
  return response.data;
}

export async function suggestInvestigationPaths(
  caseId: string
): Promise<InvestigationPathSuggestion[]> {
  const response = await api.get<InvestigationPathSuggestion[]>(
    `/assistant/cases/${caseId}/paths`
  );
  return response.data;
}

export async function predictNextStep(caseId: string): Promise<NextStepPrediction> {
  const response = await api.get<NextStepPrediction>(`/assistant/cases/${caseId}/next-step`);
  return response.data;
}

export async function listDefensiveRecommendations(
  caseId: string
): Promise<DefensiveRecommendation[]> {
  const response = await api.get<DefensiveRecommendation[]>(
    `/assistant/cases/${caseId}/recommendations`
  );
  return response.data;
}

export async function listAttackDna(caseId: string): Promise<AttackDnaMatch[]> {
  const response = await api.get<AttackDnaMatch[]>(`/assistant/cases/${caseId}/attack-dna`);
  return response.data;
}

export async function generateJsonReport(caseId: string): Promise<Record<string, unknown>> {
  const response = await api.get<Record<string, unknown>>(`/assistant/cases/${caseId}/report`, {
    params: { fmt: "json" }
  });
  return response.data;
}

export async function advancedSearch(query: string, caseId?: string): Promise<AdvancedSearchResponse> {
  const response = await api.post<AdvancedSearchResponse>("/search", {
    query,
    case_id: caseId || null
  });
  return response.data;
}

export async function queueCaseIndex(caseId: string): Promise<{ status: string; case_id: string }> {
  const response = await api.post<{ status: string; case_id: string }>(
    `/search/index/cases/${caseId}/queue`
  );
  return response.data;
}

export async function listPlatformPlugins(): Promise<PluginRecord[]> {
  const response = await api.get<PluginRecord[]>("/enterprise/plugins");
  return response.data;
}

export async function getRuntimeConfiguration(): Promise<RuntimeConfiguration> {
  const response = await api.get<RuntimeConfiguration>("/enterprise/configuration");
  return response.data;
}

export async function getRoleDashboard(): Promise<RoleDashboard> {
  const response = await api.get<RoleDashboard>("/enterprise/dashboard");
  return response.data;
}

// ---------------------------------------------------------------------------
// Port Intelligence Engine API
// ---------------------------------------------------------------------------

export async function getPortOverview(): Promise<PortOverviewMetrics> {
  const response = await api.get<PortOverviewMetrics>("/ports/overview");
  return response.data;
}

export async function listMonitoredHosts(): Promise<HostRecord[]> {
  const response = await api.get<HostRecord[]>("/ports/hosts");
  return response.data;
}

export async function listPorts(params?: {
  hostId?: string;
  protocol?: PortProtocol;
  exposure?: ExposureLevel;
  riskLevel?: RiskLevel;
  baselineStatus?: BaselineStatus;
  activeOnly?: boolean;
  limit?: number;
  offset?: number;
}): Promise<PortObservationRecord[]> {
  const response = await api.get<PortObservationRecord[]>("/ports", {
    params: {
      host_id: params?.hostId,
      protocol: params?.protocol,
      exposure: params?.exposure,
      risk_level: params?.riskLevel,
      baseline_status: params?.baselineStatus,
      active_only: params?.activeOnly ?? true,
      limit: params?.limit ?? 100,
      offset: params?.offset ?? 0
    }
  });
  return response.data;
}

export async function getPortDetail(portId: string): Promise<PortObservationRecord> {
  const response = await api.get<PortObservationRecord>(`/ports/${portId}`);
  return response.data;
}

export async function triggerPortScan(payload?: {
  hostname?: string;
  role?: string;
  sockets?: unknown[];
}): Promise<PortScanResult> {
  const response = await api.post<PortScanResult>("/ports/scan", payload || {});
  return response.data;
}

export async function listPortBaselines(params?: {
  hostId?: string;
  role?: string;
}): Promise<PortBaselineRecord[]> {
  const response = await api.get<PortBaselineRecord[]>("/ports/baselines/all", {
    params: { host_id: params?.hostId, role: params?.role }
  });
  return response.data;
}

export async function createPortBaseline(payload: {
  host_id?: string | null;
  role?: string | null;
  protocol: PortProtocol;
  port: number;
  address_pattern?: string | null;
  process_name_pattern?: string | null;
  service_name?: string | null;
  is_allowed: boolean;
  description?: string;
}): Promise<PortBaselineRecord> {
  const response = await api.post<PortBaselineRecord>("/ports/baselines/create", payload);
  return response.data;
}

export async function deletePortBaseline(baselineId: string): Promise<void> {
  await api.delete(`/ports/baselines/${baselineId}`);
}

export async function listPortEvents(params?: {
  hostId?: string;
  limit?: number;
  offset?: number;
}): Promise<PortEventRecord[]> {
  const response = await api.get<PortEventRecord[]>("/ports/events/all", {
    params: { host_id: params?.hostId, limit: params?.limit ?? 50, offset: params?.offset ?? 0 }
  });
  return response.data;
}

export async function listPortAlerts(params?: {
  hostId?: string;
  unacknowledgedOnly?: boolean;
}): Promise<PortAlertRecord[]> {
  const response = await api.get<PortAlertRecord[]>("/ports/alerts/all", {
    params: {
      host_id: params?.hostId,
      unacknowledged_only: params?.unacknowledgedOnly ?? false
    }
  });
  return response.data;
}

export async function acknowledgePortAlert(alertId: string): Promise<PortAlertRecord> {
  const response = await api.patch<PortAlertRecord>(`/ports/alerts/${alertId}/acknowledge`);
  return response.data;
}

