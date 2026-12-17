import { FormEvent, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  FlaskConical,
  Search,
  Shield,
  ShieldAlert,
  X
} from "lucide-react";

import {
  ingestSecurityEvents,
  listSecurityEvents,
  requestResponseAction
} from "../../api/cyberhunter";
import type {
  AttackCategory,
  DataEnvironment,
  EventClassification,
  ResponseActionType,
  SecurityEventRecord,
  Severity,
  TelemetrySource
} from "../../types/cyberhunter";
import {
  ClassificationBadge,
  EnvironmentBadge,
  SeverityBadge
} from "../Badge";

interface LiveAttackMonitorViewProps {
  canWrite: boolean;
  onNotify: (msg: string) => void;
  onError: (err: unknown) => void;
}

const ATTACK_CATEGORIES: AttackCategory[] = [
  "brute_force",
  "port_scan",
  "network_recon",
  "malware_activity",
  "suspicious_process",
  "c2_indicator",
  "dns_tunneling",
  "lateral_movement",
  "privilege_escalation",
  "suspicious_auth",
  "data_exfiltration",
  "ransomware",
  "web_attack",
  "phishing",
  "port_anomaly"
];

export function LiveAttackMonitorView({
  canWrite,
  onNotify,
  onError
}: LiveAttackMonitorViewProps) {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [classificationFilter, setClassificationFilter] = useState<string>("");
  const [categoryFilter, setCategoryFilter] = useState<string>("");
  const [envFilter, setEnvFilter] = useState<string>("");
  const [sortField, setSortField] = useState<"timestamp" | "risk_score" | "confidence">("timestamp");
  const [sortDesc, setSortDesc] = useState(true);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventRecord | null>(null);
  const [showLabReplay, setShowLabReplay] = useState(false);

  const [labForm, setLabForm] = useState({
    source_type: "suricata" as TelemetrySource,
    src_ip: "198.51.100.44",
    dest_ip: "10.20.4.15",
    dest_port: "443",
    protocol: "TCP",
    hostname: "srv-app-02",
    username: "svc-deploy",
    process_name: "powershell.exe",
    command_line: "powershell -enc SQBFAFgA",
    domain: "cdn-update.example",
    summary: "Controlled lab replay: suspicious encoded execution with external C2 beacon"
  });

  const eventsQuery = useQuery({
    queryKey: [
      "security-events",
      severityFilter,
      classificationFilter,
      categoryFilter,
      envFilter,
      search
    ],
    queryFn: () =>
      listSecurityEvents({
        severity: (severityFilter as Severity) || undefined,
        classification: (classificationFilter as EventClassification) || undefined,
        attackCategory: (categoryFilter as AttackCategory) || undefined,
        environment: (envFilter as DataEnvironment) || undefined,
        query: search || undefined,
        limit: 200
      }),
    refetchInterval: 10_000
  });

  const ingestMutation = useMutation({
    mutationFn: ingestSecurityEvents,
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["security-events"] });
      void queryClient.invalidateQueries({ queryKey: ["soc-posture"] });
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      onNotify(
        `Ingested ${res.ingested_count} lab event(s) in ${res.latency_ms}ms (${res.deduplicated_count} deduplicated).`
      );
      setShowLabReplay(false);
    },
    onError
  });

  const responseMutation = useMutation({
    mutationFn: requestResponseAction,
    onSuccess: (action) => {
      void queryClient.invalidateQueries({ queryKey: ["response-actions"] });
      onNotify(`Queued ${action.action_type} on ${action.target} (${action.status}).`);
    },
    onError
  });

  const sortedEvents = useMemo(() => {
    const items = [...(eventsQuery.data ?? [])];
    items.sort((a, b) => {
      let cmp = 0;
      if (sortField === "timestamp") {
        cmp = Date.parse(a.timestamp) - Date.parse(b.timestamp);
      } else if (sortField === "risk_score") {
        cmp = a.risk_score - b.risk_score;
      } else {
        cmp = a.confidence - b.confidence;
      }
      return sortDesc ? -cmp : cmp;
    });
    return items;
  }, [eventsQuery.data, sortField, sortDesc]);

  function toggleSort(field: "timestamp" | "risk_score" | "confidence") {
    if (sortField === field) {
      setSortDesc((prev) => !prev);
    } else {
      setSortField(field);
      setSortDesc(true);
    }
  }

  function submitLabEvent(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    ingestMutation.mutate({
      environment: "simulated",
      events: [
        {
          source_type: labForm.source_type,
          detection_source: "lab-telemetry-replay",
          environment: "simulated",
          src_ip: labForm.src_ip || undefined,
          dest_ip: labForm.dest_ip || undefined,
          dest_port: labForm.dest_port ? Number(labForm.dest_port) : undefined,
          protocol: labForm.protocol || undefined,
          hostname: labForm.hostname || undefined,
          username: labForm.username || undefined,
          process_name: labForm.process_name || undefined,
          command_line: labForm.command_line || undefined,
          domain: labForm.domain || undefined,
          summary: labForm.summary,
          raw: {
            lab_replay: true,
            source_type: labForm.source_type,
            command_line: labForm.command_line
          }
        }
      ]
    });
  }

  function initiateContainment(ev: SecurityEventRecord, actionType: ResponseActionType, target: string) {
    responseMutation.mutate({
      incident_id: ev.incident_id,
      case_id: ev.case_id,
      security_event_id: ev.id,
      action_type: actionType,
      target,
      rationale: `Initiated from Live Attack Monitor for ${ev.attack_category} event (${ev.evidence_summary}).`
    });
  }

  return (
    <div className="space-y-4">
      {/* Filter & Action Toolbar */}
      <div className="soc-panel p-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative min-w-[220px] flex-1">
            <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP, host, user, domain, process, summary..."
              className="w-full rounded border border-line py-1.5 pl-8 pr-3 text-xs"
            />
          </div>
          <select
            value={classificationFilter}
            onChange={(e) => setClassificationFilter(e.target.value)}
            className="rounded border border-line px-2.5 py-1.5 text-xs"
          >
            <option value="">All Classifications</option>
            <option value="confirmed_incident">Confirmed Incident</option>
            <option value="potential_attack">Potential Attack</option>
            <option value="suspicious_activity">Suspicious Activity</option>
            <option value="observed_event">Observed Event</option>
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded border border-line px-2.5 py-1.5 text-xs"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="rounded border border-line px-2.5 py-1.5 text-xs"
          >
            <option value="">All Attack Categories</option>
            {ATTACK_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c.replace(/_/g, " ")}
              </option>
            ))}
          </select>
          <select
            value={envFilter}
            onChange={(e) => setEnvFilter(e.target.value)}
            className="rounded border border-line px-2.5 py-1.5 text-xs"
          >
            <option value="">All Environments</option>
            <option value="live">Live Telemetry</option>
            <option value="historical">Historical</option>
            <option value="simulated">Simulated Lab</option>
            <option value="test">Test</option>
          </select>
          {canWrite ? (
            <button
              type="button"
              onClick={() => setShowLabReplay((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded border border-blue-700/60 bg-blue-950/50 px-3 py-1.5 text-xs font-semibold text-blue-200 hover:bg-blue-900/60"
            >
              <FlaskConical size={13} /> Lab Telemetry Replay
            </button>
          ) : null}
        </div>
      </div>

      {/* Controlled Lab Replay Form (Explicitly Tagged as Simulated) */}
      {showLabReplay && canWrite ? (
        <form onSubmit={submitLabEvent} className="soc-panel border-blue-700/50 p-4">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h3 className="text-xs font-bold uppercase tracking-wider text-blue-300">
                Authorized Lab Telemetry Replay (Tagged: SIMULATED)
              </h3>
              <p className="text-[11px] text-slate-400">
                Submit a controlled synthetic telemetry event through the live detection, scoring, and incident correlation pipeline.
              </p>
            </div>
            <button type="button" onClick={() => setShowLabReplay(false)} className="text-slate-400 hover:text-slate-200">
              <X size={16} />
            </button>
          </div>
          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-5 text-xs">
            <label className="block">
              <span className="text-slate-400">Source Type</span>
              <select
                value={labForm.source_type}
                onChange={(e) => setLabForm({ ...labForm, source_type: e.target.value as TelemetrySource })}
                className="mt-1 w-full rounded border border-line px-2 py-1.5"
              >
                <option value="suricata">suricata</option>
                <option value="sysmon">sysmon</option>
                <option value="zeek">zeek</option>
                <option value="linux_auth">linux_auth</option>
                <option value="firewall">firewall</option>
                <option value="dns">dns</option>
                <option value="endpoint_telemetry">endpoint_telemetry</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-400">Source IP</span>
              <input
                value={labForm.src_ip}
                onChange={(e) => setLabForm({ ...labForm, src_ip: e.target.value })}
                className="mt-1 w-full rounded border border-line px-2 py-1.5 font-mono"
              />
            </label>
            <label className="block">
              <span className="text-slate-400">Destination IP</span>
              <input
                value={labForm.dest_ip}
                onChange={(e) => setLabForm({ ...labForm, dest_ip: e.target.value })}
                className="mt-1 w-full rounded border border-line px-2 py-1.5 font-mono"
              />
            </label>
            <label className="block">
              <span className="text-slate-400">Host</span>
              <input
                value={labForm.hostname}
                onChange={(e) => setLabForm({ ...labForm, hostname: e.target.value })}
                className="mt-1 w-full rounded border border-line px-2 py-1.5"
              />
            </label>
            <label className="block">
              <span className="text-slate-400">Process / Command</span>
              <input
                value={labForm.command_line}
                onChange={(e) => setLabForm({ ...labForm, command_line: e.target.value })}
                className="mt-1 w-full rounded border border-line px-2 py-1.5 font-mono"
              />
            </label>
          </div>
          <div className="mt-3 flex flex-wrap items-end gap-3 text-xs">
            <label className="flex-1 min-w-[260px]">
              <span className="text-slate-400">Event Summary</span>
              <input
                value={labForm.summary}
                onChange={(e) => setLabForm({ ...labForm, summary: e.target.value })}
                required
                className="mt-1 w-full rounded border border-line px-2 py-1.5"
              />
            </label>
            <button
              type="submit"
              disabled={ingestMutation.isPending}
              className="rounded bg-blue-600 px-4 py-1.5 font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
            >
              {ingestMutation.isPending ? "Processing..." : "Ingest Simulated Event"}
            </button>
          </div>
        </form>
      ) : null}

      {/* Main Live Security Event Table + Evidence Drill-Down */}
      <div className={`grid gap-4 ${selectedEvent ? "xl:grid-cols-[1fr_420px]" : ""}`}>
        <section className="soc-panel overflow-hidden">
          <header className="soc-panel-header">
            <div className="flex items-center gap-2">
              <ShieldAlert size={14} className="text-cyan-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Detected Security Events ({sortedEvents.length})
              </h3>
            </div>
            <span className="text-[11px] text-slate-400">
              Click any row to inspect full evidence &amp; risk attribution
            </span>
          </header>

          <div className="overflow-x-auto max-h-[640px]">
            <table className="soc-table">
              <thead>
                <tr>
                  <th className="cursor-pointer" onClick={() => toggleSort("timestamp")}>
                    Timestamp {sortField === "timestamp" ? (sortDesc ? "▼" : "▲") : ""}
                  </th>
                  <th>Env</th>
                  <th>Classification</th>
                  <th>Category</th>
                  <th>Source -&gt; Dest</th>
                  <th>Host / User</th>
                  <th>MITRE</th>
                  <th>Severity</th>
                  <th className="cursor-pointer" onClick={() => toggleSort("risk_score")}>
                    Risk {sortField === "risk_score" ? (sortDesc ? "▼" : "▲") : ""}
                  </th>
                  <th className="cursor-pointer" onClick={() => toggleSort("confidence")}>
                    Conf {sortField === "confidence" ? (sortDesc ? "▼" : "▲") : ""}
                  </th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {sortedEvents.length === 0 ? (
                  <tr>
                    <td colSpan={11} className="py-10 text-center text-slate-500">
                      {eventsQuery.isLoading
                        ? "Querying security telemetry..."
                        : "No security events match current filters."}
                    </td>
                  </tr>
                ) : (
                  sortedEvents.map((ev) => (
                    <tr
                      key={ev.id}
                      onClick={() => setSelectedEvent(ev)}
                      className={`cursor-pointer ${
                        selectedEvent?.id === ev.id ? "bg-cyan-950/30" : ""
                      }`}
                    >
                      <td className="whitespace-nowrap font-mono text-[11px] text-slate-300 tabular-nums">
                        {new Date(ev.timestamp).toLocaleString()}
                      </td>
                      <td>
                        <EnvironmentBadge value={ev.environment} />
                      </td>
                      <td>
                        <ClassificationBadge value={ev.classification} />
                      </td>
                      <td className="font-medium capitalize text-slate-200">
                        {ev.attack_category.replace(/_/g, " ")}
                      </td>
                      <td className="font-mono text-[11px] text-slate-300">
                        {ev.src_ip || "*"}
                        {ev.src_port ? `:${ev.src_port}` : ""} -&gt; {ev.dest_ip || "*"}
                        {ev.dest_port ? `:${ev.dest_port}` : ""}
                        {ev.protocol ? ` (${ev.protocol})` : ""}
                      </td>
                      <td className="text-[11px] text-slate-300">
                        <div>{ev.hostname || "-"}</div>
                        {ev.username ? (
                          <div className="font-mono text-[10px] text-slate-400">{ev.username}</div>
                        ) : null}
                      </td>
                      <td className="font-mono text-[11px] text-cyan-400">
                        {ev.mitre_technique_id || "-"}
                      </td>
                      <td>
                        <SeverityBadge value={ev.severity} />
                      </td>
                      <td className="font-mono font-bold text-slate-100 tabular-nums">
                        {ev.risk_score}
                      </td>
                      <td className="font-mono text-slate-300 tabular-nums">{ev.confidence}%</td>
                      <td className="text-[11px] text-slate-400">{ev.detection_source}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Evidence Drill-Down Panel */}
        {selectedEvent ? (
          <aside className="soc-panel flex flex-col max-h-[700px] overflow-y-auto">
            <header className="soc-panel-header">
              <div className="flex items-center gap-2">
                <AlertTriangle size={14} className="text-amber-400" />
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-100">
                  Event Evidence Drill-Down
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X size={15} />
              </button>
            </header>

            <div className="space-y-4 p-4 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge value={selectedEvent.severity} />
                <ClassificationBadge value={selectedEvent.classification} />
                <EnvironmentBadge value={selectedEvent.environment} />
                <span className="ml-auto font-mono text-[11px] text-slate-400">
                  Rule: {selectedEvent.rule_id || "heuristic"}
                </span>
              </div>

              <div>
                <p className="font-semibold text-slate-100">{selectedEvent.evidence_summary}</p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  Event ID: {selectedEvent.id}
                </p>
              </div>

              <dl className="grid grid-cols-2 gap-2 rounded border border-line bg-panel p-3">
                <div>
                  <dt className="text-[10px] uppercase text-slate-400">Source IP / Port</dt>
                  <dd className="font-mono text-slate-200">
                    {selectedEvent.src_ip || "-"}:{selectedEvent.src_port || "*"}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-slate-400">Dest IP / Port</dt>
                  <dd className="font-mono text-slate-200">
                    {selectedEvent.dest_ip || "-"}:{selectedEvent.dest_port || "*"}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-slate-400">Hostname</dt>
                  <dd className="font-mono text-slate-200">{selectedEvent.hostname || "-"}</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-slate-400">Username</dt>
                  <dd className="font-mono text-slate-200">{selectedEvent.username || "-"}</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-slate-400">Process</dt>
                  <dd className="font-mono text-slate-200">{selectedEvent.process_name || "-"}</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-slate-400">MITRE ATT&amp;CK</dt>
                  <dd className="font-mono text-cyan-400">
                    {selectedEvent.mitre_technique_id || "None"}{" "}
                    {selectedEvent.mitre_tactic ? `(${selectedEvent.mitre_tactic})` : ""}
                  </dd>
                </div>
              </dl>

              {/* Explainable Risk Factors */}
              <div>
                <p className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  Explainable Risk Breakdown ({selectedEvent.risk_score}/100)
                </p>
                <div className="space-y-1.5">
                  {selectedEvent.risk_explanation.map((factor, idx) => (
                    <div
                      key={`${factor.factor}-${idx}`}
                      className="rounded border border-line bg-panel px-2.5 py-2"
                    >
                      <div className="flex justify-between font-semibold text-slate-200">
                        <span>{factor.factor.replace(/_/g, " ")}</span>
                        <span className="font-mono text-cyan-400">+{factor.weight}</span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-slate-400">{factor.detail}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Defensive Containment Actions */}
              {canWrite ? (
                <div className="space-y-2 border-t border-line pt-3">
                  <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    Initiate Defensive Response (Approval-Gated)
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {selectedEvent.src_ip ? (
                      <button
                        type="button"
                        onClick={() =>
                          initiateContainment(selectedEvent, "block_ip", selectedEvent.src_ip!)
                        }
                        className="inline-flex items-center gap-1 rounded border border-red-700/60 bg-red-950/50 px-2.5 py-1 text-[11px] font-semibold text-red-200 hover:bg-red-900/60"
                      >
                        <Shield size={11} /> Block {selectedEvent.src_ip}
                      </button>
                    ) : null}
                    {selectedEvent.hostname ? (
                      <button
                        type="button"
                        onClick={() =>
                          initiateContainment(
                            selectedEvent,
                            "isolate_endpoint",
                            selectedEvent.hostname!
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-amber-700/60 bg-amber-950/50 px-2.5 py-1 text-[11px] font-semibold text-amber-200 hover:bg-amber-900/60"
                      >
                        Isolate {selectedEvent.hostname}
                      </button>
                    ) : null}
                    {selectedEvent.domain ? (
                      <button
                        type="button"
                        onClick={() =>
                          initiateContainment(selectedEvent, "block_domain", selectedEvent.domain!)
                        }
                        className="inline-flex items-center gap-1 rounded border border-blue-700/60 bg-blue-950/50 px-2.5 py-1 text-[11px] font-semibold text-blue-200 hover:bg-blue-900/60"
                      >
                        Block Domain
                      </button>
                    ) : null}
                  </div>
                </div>
              ) : null}

              <div>
                <p className="mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  Raw Event Telemetry
                </p>
                <pre className="max-h-48 overflow-auto rounded border border-line bg-[#06090d] p-2.5 font-mono text-[11px] text-slate-300">
                  {JSON.stringify(selectedEvent.raw_payload, null, 2)}
                </pre>
              </div>
            </div>
          </aside>
        ) : null}
      </div>
    </div>
  );
}
