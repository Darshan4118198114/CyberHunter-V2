import { FormEvent, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Bot,
  Briefcase,
  Clock,
  Crosshair,
  Database,
  FileCheck2,
  FilePlus2,
  GitBranch,
  GitFork,
  Globe,
  Grid3X3,
  LayoutDashboard,
  Lock,
  Network,
  Radio,
  Scale,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  UploadCloud,
  UserCog
} from "lucide-react";


import { errorMessage } from "../api/client";
import {
  addEvidence,
  addObservation,
  assignCase,
  closeCase,
  createCase,
  createEvidenceRelationship,
  createEvidenceVersion,
  createInvestigation,
  createUser,
  extractCaseIocs,
  advancedSearch,
  explainCase,
  generateJsonReport,
  getEvidenceCorrelations,
  getCase,
  getCaseGraph,
  getMitreMatrix,
  getRoleDashboard,
  getRuntimeConfiguration,
  listAffectedAssets,
  listAttackDna,
  listCampaigns,
  listCases,
  listDefensiveRecommendations,
  listPlatformPlugins,
  listSessions,
  listUsers,
  listIngestionPlugins,
  listIngestions,
  listObservations,
  listIocs,
  listThreatIntelPlugins,
  mapMitre,
  predictNextStep,
  queueCaseIndex,
  runDetection,
  searchGraph,
  searchEvidence,
  syncCaseGraph,
  summarizeCase,
  suggestInvestigationPaths,
  unlockUser,
  updateProfile,
  updateUser,
  uploadTelemetry,
  type EvidenceInput
} from "../api/cyberhunter";
import { SeverityBadge, StatusBadge } from "../components/Badge";
import { InvestigationInsights } from "../components/InvestigationInsights";
import { PortIntelligence } from "../components/PortIntelligence";
import { CommandCentreView } from "../components/soc/CommandCentreView";
import { ForensicsWorkspaceView } from "../components/soc/ForensicsWorkspaceView";
import { IncidentsAndResponseView } from "../components/soc/IncidentsAndResponseView";
import { LiveAttackMonitorView } from "../components/soc/LiveAttackMonitorView";
import { ThreatHuntingView } from "../components/soc/ThreatHuntingView";
import { ThreatIntelCentreView } from "../components/soc/ThreatIntelCentreView";
import { TimelineGraphAttributionView } from "../components/soc/TimelineGraphAttributionView";
import type { StreamStatusState } from "../hooks/useSocStream";
import { useAuthStore } from "../store/auth";
import type {
  CaseRecord,
  EvidenceKind,
  EvidenceRecord,
  EvidenceStatus,
  IngestionPlugin,
  IngestionRecord,
  IOCRecord,
  IOCType,
  MitreMatrixCell,
  PluginRecord,
  Severity,
  TelemetryFormat,
  TelemetrySource,
  User,
  UserRole
} from "../types/cyberhunter";

const severities: Severity[] = ["low", "medium", "high", "critical"];
const evidenceKinds: EvidenceKind[] = ["indicator", "log", "file", "network_event", "note"];
const evidenceStatuses: EvidenceStatus[] = ["active", "superseded", "retracted"];
const roles: UserRole[] = ["admin", "analyst", "threat_hunter", "viewer"];
const telemetrySources: TelemetrySource[] = [
  "sysmon",
  "zeek",
  "suricata",
  "windows_event_log",
  "linux_auth",
  "firewall",
  "dns",
  "endpoint_telemetry",
  "generic_json",
  "generic_csv"
];
const telemetryFormats: TelemetryFormat[] = ["json", "jsonl", "csv", "zeek_tsv", "syslog"];
const iocTypes: IOCType[] = ["ip", "hash", "url", "email", "registry", "service", "domain"];

type View =
  | "command-centre"
  | "live-attacks"
  | "intel"
  | "hunting"
  | "timeline"
  | "attack-graph"
  | "attribution"
  | "incidents"
  | "response"
  | "forensics"
  | "cases"
  | "evidence"
  | "ingestion"
  | "ports"
  | "workspace"
  | "assistant"
  | "graph"
  | "intelligence"
  | "enterprise"
  | "profile"
  | "admin";

const viewDetails: Record<View, { title: string; description: string }> = {
  "command-centre": {
    title: "SOC Command Centre",
    description:
      "Real-time security posture, active incidents, proactive threat chains, and collector pipeline health."
  },
  "live-attacks": {
    title: "Live Attack Monitoring",
    description:
      "Continuously updated security event telemetry with classification, MITRE ATT&CK mapping, risk breakdown, and drill-down."
  },
  intel: {
    title: "Threat Intelligence & MITRE ATT&CK",
    description:
      "Multi-provider IOC reputation enrichment (AbuseIPDB, VirusTotal, OTX, MISP, OpenCTI), freshness tracking, and ATT&CK coverage."
  },
  hunting: {
    title: "Threat Hunting Workspace",
    description:
      "Structured multi-field hunting across IPs, domains, hashes, users, hosts, processes, and reusable saved queries."
  },
  timeline: {
    title: "Attack Timeline",
    description:
      "Chronological incident reconstruction across network, authentication, endpoint, port, and defensive response streams."
  },
  "attack-graph": {
    title: "Interactive Attack Graph",
    description:
      "Evidence-derived relationship graph linking source/destination IPs, hosts, users, processes, domains, and MITRE techniques."
  },
  attribution: {
    title: "Probabilistic Attribution Engine",
    description:
      "Evidence-based threat cluster probability assessment with supporting/contradictory evidence and explicit uncertainty."
  },
  incidents: {
    title: "Incident Management",
    description:
      "Enterprise incident lifecycle tracking with severity, assignment, correlated events, analyst notes, and resolution."
  },
  response: {
    title: "Automated Response Centre",
    description:
      "Approval-gated defensive containment, firewall/EDR webhook execution, rollback, audit trail, and emergency stop."
  },
  forensics: {
    title: "Forensic Evidence Workspace",
    description:
      "Cryptographic SHA-256 integrity verification, chain-of-custody provenance, audit access counts, and exportable reports."
  },
  cases: {
    title: "Investigation Cases",
    description: "Create, assign, review, and close evidence-backed investigations."
  },
  evidence: {
    title: "Evidence Ledger",
    description: "Search immutable records, inspect lineage, create versions, and connect related evidence."
  },
  ingestion: {
    title: "Telemetry Ingestion",
    description: "Validate and process supported collector data through the durable ingestion pipeline."
  },
  ports: {
    title: "Port Intelligence Engine",
    description: "Continuous host attack surface monitoring, reachability, process mapping, and risk scoring."
  },
  workspace: {
    title: "Case Detection Insights",
    description: "Run explainable detection, review risk, correlate evidence, and reconstruct the case timeline."
  },
  assistant: {
    title: "Investigation Assistant",
    description: "Generate evidence-cited summaries, paths, defensive recommendations, and reports."
  },
  graph: {
    title: "Case Knowledge Graph",
    description: "Explore case entities and relationships, synchronize Neo4j knowledge, and group campaigns."
  },
  intelligence: {
    title: "Case IOC & MITRE Matrix",
    description: "Extract case indicators, map MITRE ATT&CK coverage, and identify affected assets."
  },
  enterprise: {
    title: "Enterprise Operations",
    description: "Inspect role metrics, advanced search, plugins, indexing, and safe runtime configuration."
  },
  profile: {
    title: "Analyst Profile",
    description: "Manage your identity and review active authenticated sessions."
  },
  admin: {
    title: "Access Administration",
    description: "Create users, assign roles, and restore locked analyst accounts."
  }
};

export function DashboardPage({ stream }: { stream: StreamStatusState }) {
  const user = useAuthStore((state) => state.user);
  const setUser = useAuthStore((state) => state.setUser);
  const [view, setView] = useState<View>("command-centre");
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const canWrite = Boolean(user && user.role !== "viewer");
  const isResponder = Boolean(user && (user.role === "admin" || user.role === "analyst"));

  const casesQuery = useQuery({ queryKey: ["cases"], queryFn: listCases });
  const usersQuery = useQuery({
    queryKey: ["users"],
    queryFn: listUsers,
    enabled: canWrite
  });

  const activeCase = useMemo(() => {
    return casesQuery.data?.find((item) => item.id === selectedCaseId) ?? casesQuery.data?.[0];
  }, [casesQuery.data, selectedCaseId]);

  const caseDetailQuery = useQuery({
    queryKey: ["case", activeCase?.id],
    queryFn: () => getCase(activeCase!.id),
    enabled: Boolean(activeCase?.id)
  });

  const evidenceQuery = useQuery({
    queryKey: ["evidence-search"],
    queryFn: () => searchEvidence()
  });
  const ingestionsQuery = useQuery({
    queryKey: ["ingestions"],
    queryFn: listIngestions,
    refetchInterval: (query) =>
      query.state.data?.some((item) => item.status === "queued" || item.status === "processing")
        ? 2_000
        : false
  });
  const pluginsQuery = useQuery({ queryKey: ["ingestion-plugins"], queryFn: listIngestionPlugins });

  const selectedEvidence = useMemo(() => {
    const fromCase = caseDetailQuery.data?.evidence.find((item) => item.id === selectedEvidenceId);
    return fromCase ?? evidenceQuery.data?.find((item) => item.id === selectedEvidenceId);
  }, [caseDetailQuery.data?.evidence, evidenceQuery.data, selectedEvidenceId]);

  function reportError(error: unknown) {
    setMessage(errorMessage(error));
  }

  return (
    <div className="soc-layout">
      <aside className="soc-sidebar" aria-label="SOC navigation modules">
        <p className="soc-nav-group-label">SOC Operations</p>
        <nav className="space-y-0.5" aria-label="SOC primary navigation">
          <NavButton active={view === "command-centre"} label="Command Centre" icon={<LayoutDashboard size={15} />} onClick={() => setView("command-centre")} />
          <NavButton active={view === "live-attacks"} label="Live Attacks" icon={<Activity size={15} />} onClick={() => setView("live-attacks")} />
          <NavButton active={view === "incidents"} label="Incidents" icon={<ShieldAlert size={15} />} onClick={() => setView("incidents")} />
          <NavButton active={view === "response"} label="Response Centre" icon={<Lock size={15} />} onClick={() => setView("response")} />
        </nav>

        <p className="soc-nav-group-label mt-2">Hunt &amp; Intelligence</p>
        <nav className="space-y-0.5" aria-label="Hunting and intelligence navigation">
          <NavButton active={view === "hunting"} label="Threat Hunting" icon={<Crosshair size={15} />} onClick={() => setView("hunting")} />
          <NavButton active={view === "intel"} label="Intel & MITRE" icon={<Globe size={15} />} onClick={() => setView("intel")} />
          <NavButton active={view === "timeline"} label="Attack Timeline" icon={<Clock size={15} />} onClick={() => setView("timeline")} />
          <NavButton active={view === "attack-graph"} label="Attack Graph" icon={<GitFork size={15} />} onClick={() => setView("attack-graph")} />
          <NavButton active={view === "attribution"} label="Attribution" icon={<Scale size={15} />} onClick={() => setView("attribution")} />
        </nav>

        <p className="soc-nav-group-label mt-2">Forensics &amp; Cases</p>
        <nav className="space-y-0.5" aria-label="Forensics and case management navigation">
          <NavButton active={view === "forensics"} label="Forensics" icon={<FileCheck2 size={15} />} onClick={() => setView("forensics")} />
          <NavButton active={view === "ports"} label="Port Monitor" icon={<Radio size={15} />} onClick={() => setView("ports")} />
          <NavButton active={view === "ingestion"} label="Telemetry Ingest" icon={<UploadCloud size={15} />} onClick={() => setView("ingestion")} />
          <NavButton active={view === "cases"} label="Cases" icon={<Briefcase size={15} />} onClick={() => setView("cases")} />
          <NavButton active={view === "evidence"} label="Evidence Ledger" icon={<Search size={15} />} onClick={() => setView("evidence")} />
          <NavButton active={view === "workspace"} label="Case Insights" icon={<GitBranch size={15} />} onClick={() => setView("workspace")} />
          <NavButton active={view === "assistant"} label="Assistant" icon={<Bot size={15} />} onClick={() => setView("assistant")} />
          <NavButton active={view === "graph"} label="Case Graph" icon={<Database size={15} />} onClick={() => setView("graph")} />
          <NavButton active={view === "intelligence"} label="Case IOCs" icon={<Grid3X3 size={15} />} onClick={() => setView("intelligence")} />
        </nav>

        <p className="soc-nav-group-label mt-2">System</p>
        <nav className="space-y-0.5" aria-label="Platform administration navigation">
          <NavButton active={view === "enterprise"} label="Enterprise Ops" icon={<Settings2 size={15} />} onClick={() => setView("enterprise")} />
          <NavButton active={view === "profile"} label="Profile" icon={<Shield size={15} />} onClick={() => setView("profile")} />
          {user?.role === "admin" ? (
            <NavButton active={view === "admin"} label="Access Admin" icon={<UserCog size={15} />} onClick={() => setView("admin")} />
          ) : null}
        </nav>

        <div className="mt-3 rounded border border-line bg-panel p-2.5 text-xs">
          <p className="text-[10px] font-bold uppercase tracking-wider text-cyan-400">Active Case Scope</p>
          <p className="mt-1 truncate font-semibold text-slate-100">{activeCase?.title ?? "None selected"}</p>
          <p className="mt-0.5 text-[11px] text-slate-400">{casesQuery.data?.length ?? 0} total cases</p>
        </div>
      </aside>

      <section className="min-w-0 space-y-4" aria-labelledby="workspace-view-title">
        <header className="soc-panel flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div>
            <p className="text-[10px] font-bold uppercase tracking-[0.14em] text-cyan-400">
              SOC Module / {view}
            </p>
            <h2 id="workspace-view-title" className="text-base font-bold text-slate-100">
              {viewDetails[view].title}
            </h2>
            <p className="text-xs text-slate-400">{viewDetails[view].description}</p>
          </div>
        </header>

      {message ? (
        <div
          className="flex items-center justify-between rounded border border-cyan-800/60 bg-cyan-950/30 px-4 py-2.5 text-xs text-cyan-100"
          role="status"
        >
          <span>{message}</span>
          <button type="button" onClick={() => setMessage(null)} className="ml-3 text-cyan-300 hover:text-white">
            Dismiss
          </button>
        </div>
      ) : null}

      {casesQuery.isError ? (
        <p className="rounded border border-red-700/60 bg-red-950/50 px-4 py-3 text-xs text-red-300" role="alert">
          {errorMessage(casesQuery.error)}
        </p>
      ) : null}

      {view === "command-centre" ? (
        <CommandCentreView
          stream={stream}
          onNavigate={(v) => setView(v as View)}
          onSelectIncident={(id) => setSelectedIncidentId(id)}
        />
      ) : null}

      {view === "live-attacks" ? (
        <LiveAttackMonitorView
          canWrite={canWrite}
          onNotify={setMessage}
          onError={reportError}
        />
      ) : null}

      {view === "intel" ? <ThreatIntelCentreView onError={reportError} /> : null}

      {view === "hunting" ? (
        <ThreatHuntingView canWrite={canWrite} onNotify={setMessage} onError={reportError} />
      ) : null}

      {view === "timeline" || view === "attack-graph" || view === "attribution" ? (
        <TimelineGraphAttributionView
          mode={view === "attack-graph" ? "graph" : view}
          activeCaseId={activeCase?.id ?? null}
        />
      ) : null}

      {view === "incidents" || view === "response" ? (
        <IncidentsAndResponseView
          mode={view}
          selectedIncidentId={selectedIncidentId}
          onSelectIncident={setSelectedIncidentId}
          canWrite={canWrite}
          isResponder={isResponder}
          onNotify={setMessage}
          onError={reportError}
        />
      ) : null}

      {view === "forensics" ? (
        <ForensicsWorkspaceView activeCaseId={activeCase?.id ?? null} onError={reportError} />
      ) : null}

      {view === "cases" ? (
        <CaseDashboard
          cases={casesQuery.data ?? []}
          users={usersQuery.data ?? []}
          activeCase={caseDetailQuery.data}
          onSelectCase={(caseId) => setSelectedCaseId(caseId)}
          onSelectEvidence={(evidenceId) => {
            setSelectedEvidenceId(evidenceId);
            setView("evidence");
          }}
          onError={reportError}
        />
      ) : null}

      {view === "evidence" ? (
        <EvidenceExplorer
          selectedEvidence={selectedEvidence}
          onSelectEvidence={setSelectedEvidenceId}
          onError={reportError}
        />
      ) : null}

      {view === "ingestion" ? (
        <IngestionPanel
          cases={casesQuery.data ?? []}
          plugins={pluginsQuery.data ?? []}
          ingestions={ingestionsQuery.data ?? []}
          onError={reportError}
        />
      ) : null}

      {view === "ports" ? (
        <PortIntelligence canWrite={canWrite} />
      ) : null}


      {view === "workspace" && activeCase ? (
        <InvestigationWorkspace
          caseId={activeCase.id}
          onError={reportError}
          onEvidenceSelect={(evidenceId) => {
            setSelectedEvidenceId(evidenceId);
            setView("evidence");
          }}
        />
      ) : null}

      {view === "assistant" && activeCase ? (
        <AssistantPanel caseId={activeCase.id} onError={reportError} />
      ) : null}

      {view === "graph" && activeCase ? (
        <GraphExplorer caseId={activeCase.id} onError={reportError} />
      ) : null}

      {view === "intelligence" && activeCase ? (
        <IntelligenceLayer caseId={activeCase.id} onError={reportError} />
      ) : null}

      {view === "profile" && user ? (
        <ProfilePanel
          user={user}
          onUpdated={(updated) => {
            setUser(updated);
            setMessage("Profile updated.");
          }}
          onError={reportError}
        />
      ) : null}

      {view === "enterprise" && user ? (
        <EnterprisePanel caseId={activeCase?.id ?? null} user={user} onError={reportError} />
      ) : null}

      {view === "admin" && user?.role === "admin" ? (
        <AdminPanel users={usersQuery.data ?? []} onError={reportError} />
      ) : null}

      {["workspace", "assistant", "graph", "intelligence"].includes(view) && !activeCase ? (
        <p className="rounded border border-line bg-surface p-6 text-xs text-slate-400">
          Create or select a case in the Cases module before opening this case-scoped view.
        </p>
      ) : null}
      </section>
    </div>
  );
}

function NavButton({
  active,
  label,
  icon,
  onClick
}: {
  active: boolean;
  label: string;
  icon: ReactNode;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`soc-nav-btn ${active ? "soc-nav-btn-active" : ""}`}
      aria-pressed={active}
    >
      <span className="flex items-center gap-2">
        {icon}
        <span>{label}</span>
      </span>
    </button>
  );
}

function CaseDashboard({
  cases,
  users,
  activeCase,
  onSelectCase,
  onSelectEvidence,
  onError
}: {
  cases: CaseRecord[];
  users: User[];
  activeCase: Awaited<ReturnType<typeof getCase>> | undefined;
  onSelectCase: (caseId: string) => void;
  onSelectEvidence: (evidenceId: string) => void;
  onError: (error: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const canWrite = useAuthStore((state) => state.user?.role !== "viewer");
  const [caseDraft, setCaseDraft] = useState({
    title: "",
    description: "",
    severity: "medium" as Severity
  });
  const [evidenceJson, setEvidenceJson] = useState("{}");
  const [metadataJson, setMetadataJson] = useState("{}");
  const [tags, setTags] = useState("");
  const [evidenceDraft, setEvidenceDraft] = useState<Omit<EvidenceInput, "content" | "metadata" | "tags">>({
    kind: "indicator",
    source: "",
    summary: "",
    confidence: 80
  });
  const [observationValue, setObservationValue] = useState("");
  const [investigationTitle, setInvestigationTitle] = useState("");

  const createCaseMutation = useMutation({
    mutationFn: createCase,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["cases"] })
  });
  const addEvidenceMutation = useMutation({
    mutationFn: ({ caseId, input }: { caseId: string; input: EvidenceInput }) => addEvidence(caseId, input),
    onSuccess: (_, variables) => {
      void queryClient.invalidateQueries({ queryKey: ["case", variables.caseId] });
      void queryClient.invalidateQueries({ queryKey: ["evidence-search"] });
    }
  });

  async function submitCase(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await createCaseMutation.mutateAsync(caseDraft);
      setCaseDraft({ title: "", description: "", severity: "medium" });
    } catch (error) {
      onError(error);
    }
  }

  async function submitEvidence(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!activeCase) return;
    try {
      const input: EvidenceInput = {
        ...evidenceDraft,
        content: JSON.parse(evidenceJson) as Record<string, unknown>,
        metadata: JSON.parse(metadataJson) as Record<string, unknown>,
        tags: tags.split(",").map((tag) => tag.trim()).filter(Boolean)
      };
      await addEvidenceMutation.mutateAsync({ caseId: activeCase.id, input });
      setEvidenceJson("{}");
      setMetadataJson("{}");
      setTags("");
    } catch (error) {
      onError(error);
    }
  }

  async function submitObservation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!activeCase) return;
    try {
      await addObservation(activeCase.id, {
        observation_type: "note",
        value: observationValue,
        source: "analyst-console",
        observed_at: new Date().toISOString(),
        metadata: {}
      });
      setObservationValue("");
      void queryClient.invalidateQueries({ queryKey: ["case", activeCase.id] });
    } catch (error) {
      onError(error);
    }
  }

  async function submitInvestigation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!activeCase) return;
    try {
      await createInvestigation(activeCase.id, {
        title: investigationTitle,
        hypothesis: "Initial investigation hypothesis captured from the analyst console.",
        findings: {}
      });
      setInvestigationTitle("");
      void queryClient.invalidateQueries({ queryKey: ["case", activeCase.id] });
    } catch (error) {
      onError(error);
    }
  }

  async function changeAssignment(assignedToId: string) {
    if (!activeCase || !assignedToId || !canWrite) return;
    try {
      await assignCase(activeCase.id, assignedToId);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["cases"] }),
        queryClient.invalidateQueries({ queryKey: ["case", activeCase.id] })
      ]);
    } catch (error) {
      onError(error);
    }
  }

  async function closeActiveCase() {
    if (!activeCase || !canWrite) return;
    try {
      await closeCase(activeCase.id, "Closed from analyst console after evidence review.");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["cases"] }),
        queryClient.invalidateQueries({ queryKey: ["case", activeCase.id] })
      ]);
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="grid gap-5 lg:grid-cols-[360px_1fr]">
      <section className="space-y-5">
        <form onSubmit={submitCase} className="rounded border border-line bg-white p-4 shadow-sm">
          <div className="mb-4 flex items-center gap-2">
            <FilePlus2 size={18} aria-hidden="true" />
            <h2 className="font-semibold text-ink">Create case</h2>
          </div>
          <TextInput label="Title" value={caseDraft.title} onChange={(value) => setCaseDraft({ ...caseDraft, title: value })} />
          <label className="mb-3 block">
            <span className="text-sm font-medium text-zinc-700">Severity</span>
            <select
              value={caseDraft.severity}
              onChange={(event) => setCaseDraft({ ...caseDraft, severity: event.target.value as Severity })}
              className="mt-1 w-full rounded border border-line px-3 py-2"
            >
              {severities.map((severity) => <option key={severity}>{severity}</option>)}
            </select>
          </label>
          <label className="mb-4 block">
            <span className="text-sm font-medium text-zinc-700">Description</span>
            <textarea
              value={caseDraft.description}
              onChange={(event) => setCaseDraft({ ...caseDraft, description: event.target.value })}
              className="mt-1 min-h-24 w-full rounded border border-line px-3 py-2"
              required
            />
          </label>
          <button disabled={!canWrite} className="w-full rounded bg-ink px-4 py-2 font-semibold text-white disabled:opacity-50">Create</button>
        </form>
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-4 py-3 font-semibold text-ink">Case dashboard</h2>
          <div className="max-h-[520px] overflow-auto">
            {cases.map((caseRecord) => (
              <button
                type="button"
                key={caseRecord.id}
                onClick={() => onSelectCase(caseRecord.id)}
                className="block w-full border-b border-line px-4 py-3 text-left hover:bg-panel"
              >
                <div className="flex items-start justify-between gap-3">
                  <p className="font-medium text-ink">{caseRecord.title}</p>
                  <SeverityBadge value={caseRecord.severity} />
                </div>
                <div className="mt-2 flex items-center justify-between">
                  <StatusBadge value={caseRecord.status} />
                  <span className="text-xs text-zinc-500">{new Date(caseRecord.updated_at).toLocaleDateString()}</span>
                </div>
              </button>
            ))}
          </div>
        </section>
      </section>

      <section className="rounded border border-line bg-white shadow-sm">
        {activeCase ? (
          <div>
            <div className="border-b border-line p-5">
              <div className="flex flex-col justify-between gap-3 sm:flex-row">
                <div>
                  <h2 className="text-xl font-bold text-ink">{activeCase.title}</h2>
                  <p className="mt-2 text-sm leading-6 text-zinc-700">{activeCase.description}</p>
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  <SeverityBadge value={activeCase.severity} />
                  <StatusBadge value={activeCase.status} />
                </div>
              </div>
              <div className="mt-4 flex flex-wrap gap-2">
                <select
                  onChange={(event) => void changeAssignment(event.target.value)}
                  disabled={!canWrite || activeCase.status === "closed"}
                  className="rounded border border-line px-3 py-2 text-sm"
                  defaultValue=""
                >
                  <option value="">Assign case</option>
                  {users.filter((item) => item.is_active).map((item) => <option key={item.id} value={item.id}>{item.full_name}</option>)}
                </select>
                <button
                  type="button"
                  onClick={() => void closeActiveCase()}
                  disabled={!canWrite || activeCase.status === "closed"}
                  className="rounded border border-line px-3 py-2 text-sm font-semibold disabled:opacity-50"
                >
                  Close case
                </button>
              </div>
            </div>
            <div className="grid gap-5 p-5 xl:grid-cols-[1fr_340px]">
              <div className="space-y-5">
                <section>
                  <h3 className="mb-3 font-semibold text-ink">Evidence</h3>
                  <div className="space-y-3">
                    {activeCase.evidence.map((evidence) => (
                      <EvidenceSummary key={evidence.id} evidence={evidence} onClick={() => onSelectEvidence(evidence.id)} />
                    ))}
                  </div>
                </section>
                <section>
                  <h3 className="mb-3 font-semibold text-ink">Investigations</h3>
                  <div className="space-y-2">
                    {activeCase.investigations.map((investigation) => (
                      <article key={investigation.id} className="rounded border border-line p-3">
                        <p className="font-medium text-ink">{investigation.title}</p>
                        <p className="mt-1 text-sm text-zinc-600">{investigation.status}</p>
                      </article>
                    ))}
                  </div>
                </section>
              </div>
              <div className="space-y-4">
                <form onSubmit={submitEvidence} className="rounded border border-line bg-panel p-4">
                  <h3 className="mb-3 font-semibold text-ink">Attach evidence</h3>
                  <Select label="Kind" value={evidenceDraft.kind} values={evidenceKinds} onChange={(value) => setEvidenceDraft({ ...evidenceDraft, kind: value as EvidenceKind })} />
                  <TextInput label="Source" value={evidenceDraft.source} onChange={(value) => setEvidenceDraft({ ...evidenceDraft, source: value })} />
                  <TextInput label="Summary" value={evidenceDraft.summary} onChange={(value) => setEvidenceDraft({ ...evidenceDraft, summary: value })} />
                  <TextInput label="Tags" value={tags} onChange={setTags} />
                  <TextInput label="Confidence" type="number" value={String(evidenceDraft.confidence)} onChange={(value) => setEvidenceDraft({ ...evidenceDraft, confidence: Number(value) })} />
                  <JsonArea label="Content JSON" value={evidenceJson} onChange={setEvidenceJson} />
                  <JsonArea label="Metadata JSON" value={metadataJson} onChange={setMetadataJson} />
                  <button disabled={!canWrite || activeCase.status === "closed"} className="w-full rounded bg-signal px-4 py-2 font-semibold text-white disabled:opacity-50">Attach</button>
                </form>
                <form onSubmit={submitObservation} className="rounded border border-line bg-panel p-4">
                  <h3 className="mb-3 font-semibold text-ink">Add observation</h3>
                  <TextInput label="Observation" value={observationValue} onChange={setObservationValue} />
                  <button disabled={!canWrite || activeCase.status === "closed"} className="w-full rounded border border-line bg-white px-4 py-2 font-semibold disabled:opacity-50">Add</button>
                </form>
                <form onSubmit={submitInvestigation} className="rounded border border-line bg-panel p-4">
                  <h3 className="mb-3 font-semibold text-ink">Start investigation</h3>
                  <TextInput label="Title" value={investigationTitle} onChange={setInvestigationTitle} />
                  <button disabled={!canWrite || activeCase.status === "closed"} className="w-full rounded border border-line bg-white px-4 py-2 font-semibold disabled:opacity-50">Start</button>
                </form>
              </div>
            </div>
          </div>
        ) : (
          <p className="p-8 text-sm text-zinc-600">Create or select a case.</p>
        )}
      </section>
    </div>
  );
}

function EvidenceExplorer({
  selectedEvidence,
  onSelectEvidence,
  onError
}: {
  selectedEvidence: EvidenceRecord | undefined;
  onSelectEvidence: (evidenceId: string) => void;
  onError: (error: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const canWrite = useAuthStore((state) => state.user?.role !== "viewer");
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [status, setStatus] = useState("");
  const [tag, setTag] = useState("");
  const [metadataJson, setMetadataJson] = useState("{}");
  const evidenceQuery = useQuery({
    queryKey: ["evidence-search", query, kind, status, tag],
    queryFn: () =>
      searchEvidence({
        query,
        kind: kind ? (kind as EvidenceKind) : undefined,
        status: status ? (status as EvidenceStatus) : undefined,
        tag
      })
  });

  async function createVersion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEvidence) return;
    try {
      await createEvidenceVersion(selectedEvidence.id, {
        kind: selectedEvidence.kind,
        source: selectedEvidence.source,
        summary: `${selectedEvidence.summary} revision`,
        confidence: selectedEvidence.confidence,
        content: selectedEvidence.content,
        metadata: JSON.parse(metadataJson) as Record<string, unknown>,
        tags: selectedEvidence.tags,
        change_summary: "Version created from the evidence detail panel."
      });
      void queryClient.invalidateQueries({ queryKey: ["evidence-search"] });
    } catch (error) {
      onError(error);
    }
  }

  async function linkToFirstEvidence() {
    if (!selectedEvidence) return;
    const target = evidenceQuery.data?.find(
      (item) => item.id !== selectedEvidence.id && item.case_id === selectedEvidence.case_id
    );
    if (!target) return;
    try {
      await createEvidenceRelationship(selectedEvidence.id, {
        target_evidence_id: target.id,
        relationship_type: "references",
        rationale: "Relationship created from the evidence explorer."
      });
      void queryClient.invalidateQueries({ queryKey: ["evidence-search"] });
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="grid gap-5 lg:grid-cols-[380px_1fr]">
      <section className="rounded border border-line bg-white shadow-sm">
        <div className="border-b border-line p-4">
          <div className="mb-3 flex items-center gap-2">
            <Network size={18} aria-hidden="true" />
            <h2 className="font-semibold text-ink">Evidence explorer</h2>
          </div>
          <TextInput label="Search" value={query} onChange={setQuery} required={false} />
          <Select label="Kind" value={kind} values={["", ...evidenceKinds]} onChange={setKind} />
          <Select label="Status" value={status} values={["", ...evidenceStatuses]} onChange={setStatus} />
          <TextInput label="Tag" value={tag} onChange={setTag} required={false} />
        </div>
        <div className="max-h-[640px] overflow-auto p-3">
          {evidenceQuery.data?.map((evidence) => (
            <EvidenceSummary key={evidence.id} evidence={evidence} onClick={() => onSelectEvidence(evidence.id)} />
          ))}
        </div>
      </section>
      <section className="rounded border border-line bg-white p-5 shadow-sm">
        {selectedEvidence ? (
          <div>
            <div className="flex flex-col justify-between gap-3 sm:flex-row">
              <div>
                <h2 className="text-xl font-bold text-ink">{selectedEvidence.summary}</h2>
                <p className="mt-1 text-sm text-zinc-600">{selectedEvidence.source}</p>
              </div>
              <span className="rounded bg-panel px-2 py-1 text-xs font-semibold text-zinc-700">
                v{selectedEvidence.version} - {selectedEvidence.status}
              </span>
            </div>
            <dl className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Fact label="Type" value={selectedEvidence.kind} />
              <Fact label="Confidence" value={`${selectedEvidence.confidence}%`} />
              <Fact label="Case" value={selectedEvidence.case_id.slice(0, 8)} />
              <Fact
                label="Producer agent"
                value={selectedEvidence.producer_agent ?? "Unknown producer"}
              />
            </dl>
            <pre className="mt-5 overflow-auto rounded bg-[#121417] p-4 text-xs text-zinc-100">
              {JSON.stringify(selectedEvidence.content, null, 2)}
            </pre>
            <form onSubmit={createVersion} className="mt-5 rounded border border-line bg-panel p-4">
              <h3 className="mb-3 font-semibold text-ink">Create version</h3>
              <JsonArea label="Version metadata JSON" value={metadataJson} onChange={setMetadataJson} />
              <button disabled={!canWrite} className="rounded bg-ink px-4 py-2 font-semibold text-white disabled:opacity-50">Create version</button>
            </form>
            <button
              type="button"
              onClick={linkToFirstEvidence}
              disabled={!canWrite}
              className="mt-3 rounded border border-line px-4 py-2 font-semibold disabled:opacity-50"
            >
              Link to first available evidence
            </button>
          </div>
        ) : (
          <p className="text-sm text-zinc-600">Select evidence to inspect immutable details.</p>
        )}
      </section>
    </div>
  );
}

function IngestionPanel({
  cases,
  plugins,
  ingestions,
  onError
}: {
  cases: CaseRecord[];
  plugins: IngestionPlugin[];
  ingestions: IngestionRecord[];
  onError: (error: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const canWrite = useAuthStore((state) => state.user?.role !== "viewer");
  const [file, setFile] = useState<File | null>(null);
  const [sourceType, setSourceType] = useState<TelemetrySource>("suricata");
  const [fileFormat, setFileFormat] = useState<TelemetryFormat>("jsonl");
  const [caseId, setCaseId] = useState("");
  const uploadMutation = useMutation({
    mutationFn: uploadTelemetry,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["ingestions"] });
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
      void queryClient.invalidateQueries({ queryKey: ["evidence-search"] });
      setFile(null);
    }
  });

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) return;
    try {
      await uploadMutation.mutateAsync({
        file,
        sourceType,
        fileFormat,
        caseId: caseId || null,
        processNow: false
      });
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="grid gap-5 lg:grid-cols-[420px_1fr]">
      <form onSubmit={submit} className="rounded border border-line bg-white p-5 shadow-sm">
        <div className="mb-4 flex items-center gap-2">
          <UploadCloud size={18} aria-hidden="true" />
          <h2 className="font-semibold text-ink">Telemetry ingestion</h2>
        </div>
        <label
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault();
            setFile(event.dataTransfer.files.item(0));
          }}
          className="mb-4 flex min-h-36 cursor-pointer items-center justify-center rounded border border-dashed border-line bg-panel p-5 text-center text-sm text-zinc-600 focus-within:border-signal"
        >
          <input
            type="file"
            className="hidden"
            onChange={(event) => setFile(event.target.files?.item(0) ?? null)}
          />
          {file ? file.name : "Drop telemetry file here or click to select"}
        </label>
        <Select
          label="Collector"
          value={sourceType}
          values={telemetrySources}
          onChange={(value) => {
            const nextSource = value as TelemetrySource;
            setSourceType(nextSource);
            const supported = plugins.find((item) => item.source_type === nextSource)?.supported_formats;
            if (supported?.length && !supported.includes(fileFormat)) {
              setFileFormat(supported[0]);
            }
          }}
        />
        <Select
          label="Format"
          value={fileFormat}
          values={plugins.find((item) => item.source_type === sourceType)?.supported_formats ?? telemetryFormats}
          onChange={(value) => setFileFormat(value as TelemetryFormat)}
        />
        <Select
          label="Target case"
          value={caseId}
          values={["", ...cases.map((item) => item.id)]}
          onChange={setCaseId}
        />
        <button
          disabled={!canWrite || !file || uploadMutation.isPending}
          className="w-full rounded bg-signal px-4 py-2 font-semibold text-white disabled:opacity-60"
        >
          {uploadMutation.isPending ? "Queueing..." : "Upload to durable queue"}
        </button>
      </form>
      <div className="space-y-5">
        <section className="rounded border border-line bg-white p-5 shadow-sm">
          <h2 className="mb-3 font-semibold text-ink">Plugin architecture</h2>
          <div className="grid gap-3 md:grid-cols-2">
            {plugins.map((plugin) => (
              <article key={plugin.name} className="rounded border border-line p-3">
                <p className="font-medium text-ink">{plugin.name}</p>
                <p className="mt-1 text-sm text-zinc-600">{plugin.description}</p>
                <p className="mt-2 text-xs text-zinc-500">{plugin.supported_formats.join(", ")}</p>
              </article>
            ))}
          </div>
        </section>
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Ingestion jobs</h2>
          <div className="divide-y divide-line">
            {ingestions.map((item) => (
              <article key={item.id} className="px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="font-medium text-ink">{item.filename}</p>
                  <span className="rounded bg-panel px-2 py-1 text-xs font-semibold text-zinc-700">
                    {item.status}
                  </span>
                </div>
                <p className="mt-1 text-sm text-zinc-600">
                  {item.source_type} / {item.file_format} - accepted {item.accepted_records} of {item.total_records}
                </p>
                {item.errors.length ? (
                  <pre className="mt-3 overflow-auto rounded bg-[#121417] p-3 text-xs text-zinc-100">
                    {JSON.stringify(item.errors, null, 2)}
                  </pre>
                ) : null}
              </article>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

function InvestigationWorkspace({
  caseId,
  onError,
  onEvidenceSelect
}: {
  caseId: string;
  onError: (error: unknown) => void;
  onEvidenceSelect: (evidenceId: string) => void;
}) {
  const queryClient = useQueryClient();
  const canWrite = useAuthStore((state) => state.user?.role !== "viewer");
  const observationsQuery = useQuery({
    queryKey: ["observations", caseId],
    queryFn: () => listObservations(caseId)
  });
  const correlationsQuery = useQuery({
    queryKey: ["correlations", caseId],
    queryFn: () => getEvidenceCorrelations(caseId)
  });
  const runMutation = useMutation({
    mutationFn: () => runDetection(caseId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["observations", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["risk", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["correlations", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["investigation-insights", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["assistant-summary", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["assistant-explain", caseId] });
    }
  });

  async function run() {
    try {
      await runMutation.mutateAsync();
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="space-y-5">
      <section className="flex flex-col gap-4 rounded border border-line bg-white p-5 shadow-sm lg:flex-row lg:items-center lg:justify-between">
        <div>
          <p className="cyber-eyebrow">Detection controls</p>
          <h2 className="mt-1 font-semibold text-ink">Recalculate from current evidence</h2>
          <p className="mt-1 max-w-3xl text-sm text-zinc-600">
            Runs rule, behavior, correlation, MITRE mapping, and investigation generation,
            then refreshes every evidence-backed insight below.
          </p>
        </div>
        <button
          type="button"
          onClick={run}
          disabled={!canWrite || runMutation.isPending}
          className="shrink-0 rounded bg-ink px-5 py-2.5 font-semibold text-white disabled:opacity-50"
        >
          {runMutation.isPending ? "Running detection..." : "Run detection engine"}
        </button>
      </section>

      <InvestigationInsights
        caseId={caseId}
        onError={onError}
        onEvidenceSelect={onEvidenceSelect}
      />

      <div className="grid gap-5 xl:grid-cols-2">
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Observation explorer</h2>
          <div className="divide-y divide-line">
            {observationsQuery.data?.map((item) => (
              <article key={item.id} className="px-5 py-4">
                <p className="font-medium text-ink">{item.value}</p>
                <p className="mt-1 text-sm text-zinc-600">{item.source}</p>
                <p className="mt-2 text-xs text-zinc-500">Evidence {item.evidence_id?.slice(0, 8)}</p>
              </article>
            ))}
            {!observationsQuery.isLoading && !observationsQuery.data?.length ? (
              <p className="px-5 py-4 text-sm text-zinc-600">
                No observations yet. Run the detection engine to analyze active evidence.
              </p>
            ) : null}
          </div>
        </section>
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Evidence correlation</h2>
          <div className="divide-y divide-line">
            {correlationsQuery.data?.map((item) => (
              <article key={`${item.observable}-${item.value}`} className="px-5 py-4">
                <p className="font-medium text-ink">{item.observable}: {item.value}</p>
                <p className="mt-1 text-sm text-zinc-600">{item.explanation}</p>
                <p className="mt-2 text-xs text-zinc-500">{item.evidence_ids.length} supporting records</p>
              </article>
            ))}
            {!correlationsQuery.isLoading && !correlationsQuery.data?.length ? (
              <p className="px-5 py-4 text-sm text-zinc-600">
                No repeated observables currently connect two or more evidence records.
              </p>
            ) : null}
          </div>
        </section>
      </div>
    </div>
  );
}

function AssistantPanel({ caseId, onError }: { caseId: string; onError: (error: unknown) => void }) {
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const summaryQuery = useQuery({
    queryKey: ["assistant-summary", caseId],
    queryFn: () => summarizeCase(caseId)
  });
  const explainQuery = useQuery({
    queryKey: ["assistant-explain", caseId],
    queryFn: () => explainCase(caseId)
  });
  const pathsQuery = useQuery({
    queryKey: ["assistant-paths", caseId],
    queryFn: () => suggestInvestigationPaths(caseId)
  });
  const nextStepQuery = useQuery({
    queryKey: ["assistant-next-step", caseId],
    queryFn: () => predictNextStep(caseId)
  });
  const recommendationsQuery = useQuery({
    queryKey: ["assistant-recommendations", caseId],
    queryFn: () => listDefensiveRecommendations(caseId)
  });
  const attackDnaQuery = useQuery({
    queryKey: ["assistant-attack-dna", caseId],
    queryFn: () => listAttackDna(caseId)
  });
  const reportMutation = useMutation({
    mutationFn: () => generateJsonReport(caseId),
    onSuccess: setReport
  });

  async function buildReport() {
    try {
      await reportMutation.mutateAsync();
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="grid gap-5 xl:grid-cols-[380px_1fr]">
      <section className="space-y-5">
        <div className="rounded border border-line bg-white p-5 shadow-sm">
          <h2 className="mb-3 font-semibold text-ink">AI investigation assistant</h2>
          {summaryQuery.data ? (
            <div>
              <p className="text-sm leading-6 text-zinc-700">
                {summaryQuery.data.executive_summary}
              </p>
              <div className="mt-4 grid grid-cols-2 gap-3">
                <Fact label="Risk" value={`${summaryQuery.data.risk_score}/100`} />
                <Fact label="Level" value={summaryQuery.data.risk_level} />
              </div>
            </div>
          ) : null}
          <button
            type="button"
            onClick={buildReport}
            className="mt-4 w-full rounded bg-ink px-4 py-2 font-semibold text-white"
          >
            {reportMutation.isPending ? "Generating..." : "Generate JSON report"}
          </button>
        </div>
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Prediction</h2>
          {nextStepQuery.data ? (
            <div className="p-5">
              <p className="font-medium text-ink">{nextStepQuery.data.predicted_step}</p>
              <p className="mt-2 text-sm text-zinc-600">{nextStepQuery.data.reasoning}</p>
              <p className="mt-3 text-xs font-semibold text-zinc-500">
                Confidence {nextStepQuery.data.confidence}%
              </p>
            </div>
          ) : null}
        </section>
        {report ? (
          <section className="rounded border border-line bg-white p-5 shadow-sm">
            <h2 className="mb-3 font-semibold text-ink">Generated report</h2>
            <pre className="max-h-80 overflow-auto rounded bg-[#121417] p-3 text-xs text-zinc-100">
              {JSON.stringify(report, null, 2)}
            </pre>
          </section>
        ) : null}
      </section>
      <div className="space-y-5">
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">
            Explain suspicious activity
          </h2>
          <div className="p-5">
            <p className="text-sm leading-6 text-zinc-700">{explainQuery.data?.explanation}</p>
            <ul className="mt-4 space-y-2 text-sm text-zinc-700">
              {explainQuery.data?.reasoning_steps.map((step) => <li key={step}>{step}</li>)}
            </ul>
          </div>
        </section>
        <section className="grid gap-5 lg:grid-cols-2">
          <div className="rounded border border-line bg-white shadow-sm">
            <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">
              Investigation paths
            </h2>
            <div className="divide-y divide-line">
              {pathsQuery.data?.map((path) => (
                <article key={path.title} className="px-5 py-4">
                  <p className="font-medium text-ink">{path.title}</p>
                  <p className="mt-1 text-sm text-zinc-600">{path.rationale}</p>
                  <p className="mt-2 text-xs text-zinc-500">
                    {path.supporting_evidence_ids.length} evidence references
                  </p>
                </article>
              ))}
            </div>
          </div>
          <div className="rounded border border-line bg-white shadow-sm">
            <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">
              Defensive recommendations
            </h2>
            <div className="divide-y divide-line">
              {recommendationsQuery.data?.map((item) => (
                <article key={`${item.action}-${item.target}`} className="px-5 py-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="font-medium text-ink">{item.action}</p>
                    <span className="rounded bg-panel px-2 py-1 text-xs font-semibold">
                      {item.priority}
                    </span>
                  </div>
                  <p className="mt-1 break-all text-sm text-zinc-700">{item.target}</p>
                  <p className="mt-2 text-sm text-zinc-600">{item.reasoning}</p>
                  <p className="mt-2 text-xs text-zinc-500">
                    Approval required: {String(item.requires_human_approval)}
                  </p>
                </article>
              ))}
            </div>
          </div>
        </section>
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">
            Attack DNA
          </h2>
          <div className="divide-y divide-line">
            {attackDnaQuery.data?.map((match) => (
              <article key={match.historical_case_id} className="px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="font-medium text-ink">{match.historical_case_title}</p>
                  <span className="rounded bg-panel px-2 py-1 text-xs font-semibold">
                    {match.similarity_score}%
                  </span>
                </div>
                <p className="mt-1 text-sm text-zinc-600">{match.explanation}</p>
                <p className="mt-2 text-xs text-zinc-500">
                  Shared tags: {match.shared_tags.join(", ") || "none"}
                </p>
              </article>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

function GraphExplorer({ caseId, onError }: { caseId: string; onError: (error: unknown) => void }) {
  const queryClient = useQueryClient();
  const canWrite = useAuthStore((state) => state.user?.role !== "viewer");
  const [query, setQuery] = useState(`case ${caseId}`);
  const graphQuery = useQuery({
    queryKey: ["graph", query],
    queryFn: () => searchGraph(query),
    enabled: query.length > 0
  });
  const campaignsQuery = useQuery({ queryKey: ["campaigns"], queryFn: listCampaigns });
  const caseGraphMutation = useMutation({
    mutationFn: () => getCaseGraph(caseId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["graph"] })
  });

  async function sync() {
    try {
      await syncCaseGraph(caseId);
      await caseGraphMutation.mutateAsync();
    } catch (error) {
      onError(error);
    }
  }

  const nodes = graphQuery.data?.nodes ?? [];
  const relationships = graphQuery.data?.relationships ?? [];

  return (
    <div className="grid gap-5 xl:grid-cols-[360px_1fr]">
      <section className="rounded border border-line bg-white p-5 shadow-sm">
        <h2 className="mb-4 font-semibold text-ink">Threat hunting search</h2>
        <TextInput label="Natural filter" value={query} onChange={setQuery} />
        <button
          type="button"
          onClick={sync}
          disabled={!canWrite}
          className="w-full rounded bg-ink px-4 py-2 font-semibold text-white disabled:opacity-50"
        >
          Sync case to Neo4j
        </button>
        <div className="mt-5 rounded border border-line bg-panel p-4">
          <p className="text-sm font-semibold text-ink">Filters</p>
          <p className="mt-2 text-sm text-zinc-600">case {caseId.slice(0, 8)}</p>
          <p className="text-sm text-zinc-600">ip 10.0.0.5</p>
          <p className="text-sm text-zinc-600">host workstation</p>
          <p className="text-sm text-zinc-600">process powershell</p>
        </div>
      </section>
      <div className="space-y-5">
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Graph explorer</h2>
          <div className="grid gap-4 p-5 lg:grid-cols-2">
            <div>
              <h3 className="mb-3 text-sm font-semibold uppercase text-zinc-500">Nodes</h3>
              <div className="space-y-2">
                {nodes.map((node) => (
                  <article key={node.id} className="rounded border border-line p-3">
                    <div className="flex items-center justify-between gap-3">
                      <p className="font-medium text-ink">{node.label}</p>
                      <span className="rounded bg-panel px-2 py-1 text-xs font-semibold">{node.type}</span>
                    </div>
                    <p className="mt-1 break-all text-xs text-zinc-500">{node.id}</p>
                  </article>
                ))}
              </div>
            </div>
            <div>
              <h3 className="mb-3 text-sm font-semibold uppercase text-zinc-500">Relationships</h3>
              <div className="space-y-2">
                {relationships.map((relationship) => (
                  <article key={relationship.id} className="rounded border border-line p-3">
                    <p className="font-medium text-ink">{relationship.type}</p>
                    <p className="mt-1 break-all text-xs text-zinc-500">
                      {relationship.source} {"->"} {relationship.target}
                    </p>
                  </article>
                ))}
              </div>
            </div>
          </div>
        </section>
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Campaign viewer</h2>
          <div className="divide-y divide-line">
            {campaignsQuery.data?.map((campaign) => (
              <article key={campaign.campaign_key} className="px-5 py-4">
                <p className="font-medium text-ink">{campaign.observable_value}</p>
                <p className="mt-1 text-sm text-zinc-600">{campaign.description}</p>
                <p className="mt-2 text-xs text-zinc-500">{campaign.case_ids.length} linked cases</p>
              </article>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

function IntelligenceLayer({
  caseId,
  onError
}: {
  caseId: string;
  onError: (error: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const canWrite = useAuthStore((state) => state.user?.role !== "viewer");
  const [iocType, setIocType] = useState("");
  const [iocQuery, setIocQuery] = useState("");
  const iocsQuery = useQuery({
    queryKey: ["iocs", iocType, iocQuery],
    queryFn: () => listIocs({ iocType: iocType ? (iocType as IOCType) : undefined, query: iocQuery })
  });
  const matrixQuery = useQuery({ queryKey: ["mitre-matrix"], queryFn: getMitreMatrix });
  const assetsQuery = useQuery({ queryKey: ["affected-assets"], queryFn: listAffectedAssets });
  const pluginsQuery = useQuery({ queryKey: ["intel-plugins"], queryFn: listThreatIntelPlugins });
  const extractMutation = useMutation({
    mutationFn: () => extractCaseIocs(caseId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["iocs"] })
  });
  const mitreMutation = useMutation({
    mutationFn: () => mapMitre(caseId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["mitre-matrix"] })
  });

  async function extract() {
    try {
      await extractMutation.mutateAsync();
      await mitreMutation.mutateAsync();
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="grid gap-5 xl:grid-cols-[360px_1fr]">
      <section className="space-y-5">
        <div className="rounded border border-line bg-white p-5 shadow-sm">
          <h2 className="mb-4 font-semibold text-ink">Intelligence actions</h2>
          <button
            type="button"
            onClick={extract}
            disabled={!canWrite || extractMutation.isPending || mitreMutation.isPending}
            className="w-full rounded bg-ink px-4 py-2 font-semibold text-white disabled:opacity-50"
          >
            Extract IOCs and map MITRE
          </button>
        </div>
        <section className="rounded border border-line bg-white p-5 shadow-sm">
          <h2 className="mb-4 font-semibold text-ink">IOC explorer</h2>
          <Select label="IOC type" value={iocType} values={["", ...iocTypes]} onChange={setIocType} />
          <TextInput label="Search" value={iocQuery} onChange={setIocQuery} required={false} />
          <div className="mt-4 space-y-2">
            {iocsQuery.data?.map((ioc: IOCRecord) => (
              <article key={ioc.id} className="rounded border border-line p-3">
                <div className="flex items-center justify-between gap-3">
                  <p className="break-all font-medium text-ink">{ioc.value}</p>
                  <span className="rounded bg-panel px-2 py-1 text-xs font-semibold">{ioc.ioc_type}</span>
                </div>
                <p className="mt-1 text-sm text-zinc-600">Confidence {ioc.confidence}%</p>
              </article>
            ))}
          </div>
        </section>
      </section>
      <div className="space-y-5">
        <MitreMatrix matrix={matrixQuery.data ?? []} />
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Affected assets</h2>
          <div className="divide-y divide-line">
            {assetsQuery.data?.map((asset) => (
              <article key={`${asset.asset_type}-${asset.value}`} className="px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="font-medium text-ink">{asset.value}</p>
                  <span className="rounded bg-panel px-2 py-1 text-xs font-semibold">{asset.risk}</span>
                </div>
                <p className="mt-1 text-sm text-zinc-600">{asset.asset_type}</p>
              </article>
            ))}
          </div>
        </section>
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Threat intel plugins</h2>
          <div className="divide-y divide-line">
            {pluginsQuery.data?.map((plugin) => (
              <article key={plugin.name} className="px-5 py-4">
                <p className="font-medium text-ink">{plugin.name}</p>
                <p className="mt-1 text-sm text-zinc-600">{plugin.description}</p>
                <p className="mt-2 text-xs text-zinc-500">{plugin.provider_type}</p>
              </article>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

function MitreMatrix({ matrix }: { matrix: MitreMatrixCell[] }) {
  return (
    <section className="rounded border border-line bg-white shadow-sm">
      <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">MITRE ATT&CK matrix</h2>
      <div className="grid gap-3 p-5 md:grid-cols-2 xl:grid-cols-3">
        {matrix.map((cell) => (
          <article key={cell.tactic} className="rounded border border-line p-3">
            <p className="font-semibold text-ink">{cell.tactic}</p>
            <div className="mt-3 space-y-2">
              {cell.techniques.map((technique) => (
                <div key={technique.technique_id} className="rounded bg-panel p-2">
                  <p className="text-sm font-medium text-ink">{technique.technique_id}</p>
                  <p className="text-xs text-zinc-600">{technique.name}</p>
                </div>
              ))}
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

function EnterprisePanel({
  caseId,
  user,
  onError
}: {
  caseId: string | null;
  user: User;
  onError: (error: unknown) => void;
}) {
  const canWrite = user.role !== "viewer";
  const [query, setQuery] = useState("");
  const dashboardQuery = useQuery({ queryKey: ["role-dashboard"], queryFn: getRoleDashboard });
  const pluginsQuery = useQuery({ queryKey: ["platform-plugins"], queryFn: listPlatformPlugins });
  const configQuery = useQuery({
    queryKey: ["runtime-configuration"],
    queryFn: getRuntimeConfiguration,
    enabled: user.role === "admin"
  });
  const searchMutation = useMutation({ mutationFn: () => advancedSearch(query, caseId ?? undefined) });
  const queueMutation = useMutation({ mutationFn: () => queueCaseIndex(caseId ?? "") });

  async function submitSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await searchMutation.mutateAsync();
    } catch (error) {
      onError(error);
    }
  }

  async function queueIndex() {
    if (!caseId) return;
    try {
      await queueMutation.mutateAsync();
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="grid gap-5 xl:grid-cols-[360px_1fr]">
      <section className="space-y-5">
        <div className="rounded border border-line bg-white p-5 shadow-sm">
          <h2 className="mb-4 font-semibold text-ink">Role dashboard</h2>
          <div className="grid gap-3">
            {dashboardQuery.data?.metrics.map((metric) => (
              <Fact key={metric.label} label={metric.label} value={String(metric.value)} />
            ))}
          </div>
        </div>
        <form onSubmit={submitSearch} className="rounded border border-line bg-white p-5 shadow-sm">
          <h2 className="mb-4 font-semibold text-ink">Advanced search</h2>
          <TextInput label="Query" value={query} onChange={setQuery} />
          <button className="w-full rounded bg-ink px-4 py-2 font-semibold text-white">
            {searchMutation.isPending ? "Searching..." : "Search"}
          </button>
          {caseId && canWrite ? (
            <button
              type="button"
              onClick={queueIndex}
              className="mt-3 w-full rounded border border-line px-4 py-2 font-semibold"
            >
              {queueMutation.isPending ? "Queueing..." : "Queue case indexing"}
            </button>
          ) : null}
        </form>
      </section>
      <div className="space-y-5">
        <section className="rounded border border-line bg-white shadow-sm">
          <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">
            Search results
          </h2>
          <div className="divide-y divide-line">
            {searchMutation.data?.hits.map((hit) => (
              <article key={`${hit.index}-${hit.id}`} className="px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-medium text-ink">{hit.title}</p>
                  <span className="rounded bg-panel px-2 py-1 text-xs font-semibold">
                    {hit.index}
                  </span>
                </div>
                <p className="mt-1 text-sm text-zinc-600">{hit.excerpt}</p>
                <p className="mt-2 text-xs text-zinc-500">
                  Backend {searchMutation.data.backend} - score {hit.score}
                </p>
              </article>
            ))}
          </div>
        </section>
        <section className="grid gap-5 lg:grid-cols-2">
          <div className="rounded border border-line bg-white shadow-sm">
            <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">
              Plugin manager
            </h2>
            <div className="divide-y divide-line">
              {pluginsQuery.data?.map((plugin: PluginRecord) => (
                <article key={`${plugin.category}-${plugin.name}`} className="px-5 py-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="font-medium text-ink">{plugin.name}</p>
                    <span className="rounded bg-panel px-2 py-1 text-xs font-semibold">
                      {plugin.status}
                    </span>
                  </div>
                  <p className="mt-1 text-sm text-zinc-600">{plugin.description}</p>
                  <p className="mt-2 text-xs text-zinc-500">{plugin.category}</p>
                </article>
              ))}
            </div>
          </div>
          <div className="rounded border border-line bg-white shadow-sm">
            <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">
              Configuration
            </h2>
            {user.role === "admin" && configQuery.data ? (
              <div className="grid gap-3 p-5">
                <Fact label="Environment" value={configQuery.data.environment} />
                <Fact label="Cache TTL" value={`${configQuery.data.cache_ttl_seconds}s`} />
                <Fact
                  label="Global rate limit"
                  value={`${configQuery.data.global_rate_limit_requests}/min`}
                />
                <Fact label="Max upload" value={`${configQuery.data.max_upload_bytes} bytes`} />
              </div>
            ) : (
              <p className="p-5 text-sm text-zinc-600">Admin role required.</p>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

function ProfilePanel({
  user,
  onUpdated,
  onError
}: {
  user: User;
  onUpdated: (user: User) => void;
  onError: (error: unknown) => void;
}) {
  const [fullName, setFullName] = useState(user.full_name);
  const sessionsQuery = useQuery({ queryKey: ["sessions"], queryFn: listSessions });

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      onUpdated(await updateProfile(fullName));
    } catch (error) {
      onError(error);
    }
  }

  return (
    <section className="grid gap-5 lg:grid-cols-[360px_1fr]">
      <form onSubmit={submit} className="rounded border border-line bg-white p-5 shadow-sm">
        <h2 className="mb-4 font-semibold text-ink">Profile</h2>
        <TextInput label="Full name" value={fullName} onChange={setFullName} />
        <button className="w-full rounded bg-signal px-4 py-2 font-semibold text-white">Save profile</button>
      </form>
      <div className="rounded border border-line bg-white p-5 shadow-sm">
        <h2 className="mb-4 font-semibold text-ink">Sessions</h2>
        <div className="space-y-3">
          {sessionsQuery.data?.map((session) => (
            <article key={session.id} className="rounded border border-line p-3">
              <p className="font-medium text-ink">{session.user_agent ?? "Unknown client"}</p>
              <p className="mt-1 text-sm text-zinc-600">
                {session.ip_address ?? "unknown ip"} - expires {new Date(session.expires_at).toLocaleString()}
              </p>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}

function AdminPanel({ users, onError }: { users: User[]; onError: (error: unknown) => void }) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState({
    email: "",
    full_name: "",
    password: "",
    role: "analyst" as UserRole
  });

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await createUser(draft);
      setDraft({ email: "", full_name: "", password: "", role: "analyst" });
      void queryClient.invalidateQueries({ queryKey: ["users"] });
    } catch (error) {
      onError(error);
    }
  }

  return (
    <div className="grid gap-5 lg:grid-cols-[360px_1fr]">
      <form onSubmit={submit} className="rounded border border-line bg-white p-5 shadow-sm">
        <h2 className="mb-4 font-semibold text-ink">Admin user management</h2>
        <TextInput label="Full name" value={draft.full_name} onChange={(value) => setDraft({ ...draft, full_name: value })} />
        <TextInput label="Email" type="email" value={draft.email} onChange={(value) => setDraft({ ...draft, email: value })} />
        <TextInput label="Password" type="password" value={draft.password} onChange={(value) => setDraft({ ...draft, password: value })} />
        <Select label="Role" value={draft.role} values={roles} onChange={(value) => setDraft({ ...draft, role: value as UserRole })} />
        <button className="w-full rounded bg-ink px-4 py-2 font-semibold text-white">Create user</button>
      </form>
      <section className="rounded border border-line bg-white shadow-sm">
        <h2 className="border-b border-line px-5 py-4 font-semibold text-ink">Users</h2>
        <div className="divide-y divide-line">
          {users.map((item) => (
            <article key={item.id} className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="font-medium text-ink">{item.full_name}</p>
                <p className="text-sm text-zinc-600">{item.email} - {item.role}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  value={item.role}
                  onChange={(event) => {
                    void updateUser(item.id, { role: event.target.value as UserRole }).then(() =>
                      queryClient.invalidateQueries({ queryKey: ["users"] })
                    );
                  }}
                  className="rounded border border-line px-2 py-1 text-sm"
                >
                  {roles.map((role) => <option key={role}>{role}</option>)}
                </select>
                <button
                  type="button"
                  onClick={() => unlockUser(item.id).then(() => queryClient.invalidateQueries({ queryKey: ["users"] })).catch(onError)}
                  className="rounded border border-line px-3 py-1 text-sm font-semibold"
                >
                  Unlock
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}

function EvidenceSummary({ evidence, onClick }: { evidence: EvidenceRecord; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="mb-3 block w-full rounded border border-line bg-white p-3 text-left hover:bg-panel"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium text-ink">{evidence.summary}</p>
        <span className="rounded bg-panel px-2 py-1 text-xs font-semibold text-zinc-700">
          {evidence.kind} - v{evidence.version}
        </span>
      </div>
      <p className="mt-1 text-sm text-zinc-600">{evidence.source}</p>
      <p className="mt-1 text-xs font-semibold text-teal-800">
        Produced by {evidence.producer_agent ?? "Unknown producer"}
        {evidence.producer_attribution === "inferred_from_source"
          ? " (inferred from source)"
          : evidence.producer_attribution === "unknown"
            ? " (not attributed)"
            : ""}
      </p>
      <div className="mt-2 flex flex-wrap gap-1">
        {evidence.tags.map((tag) => <span key={tag} className="rounded bg-teal-50 px-2 py-1 text-xs text-teal-800">{tag}</span>)}
      </div>
    </button>
  );
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded border border-line bg-panel p-3">
      <dt className="text-xs uppercase text-zinc-500">{label}</dt>
      <dd className="mt-1 font-semibold text-ink">{value}</dd>
    </div>
  );
}

function TextInput({
  label,
  value,
  onChange,
  type = "text",
  required = true
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  type?: string;
  required?: boolean;
}) {
  return (
    <label className="mb-3 block">
      <span className="text-sm font-medium text-zinc-700">{label}</span>
      <input
        type={type}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="mt-1 w-full rounded border border-line px-3 py-2"
        required={required}
      />
    </label>
  );
}

function Select({
  label,
  value,
  values,
  onChange
}: {
  label: string;
  value: string;
  values: string[];
  onChange: (value: string) => void;
}) {
  return (
    <label className="mb-3 block">
      <span className="text-sm font-medium text-zinc-700">{label}</span>
      <select
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="mt-1 w-full rounded border border-line px-3 py-2"
      >
        {values.map((item) => <option key={item} value={item}>{item || "any"}</option>)}
      </select>
    </label>
  );
}

function JsonArea({
  label,
  value,
  onChange
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="mb-3 block">
      <span className="text-sm font-medium text-zinc-700">{label}</span>
      <textarea
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="mt-1 min-h-24 w-full rounded border border-line px-3 py-2 font-mono text-sm"
        required
      />
    </label>
  );
}
