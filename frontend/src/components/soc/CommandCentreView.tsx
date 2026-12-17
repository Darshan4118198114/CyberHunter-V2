import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertOctagon,
  Cpu,
  Database,
  Lock,
  Radio,
  Server,
  ShieldAlert,
  ShieldCheck
} from "lucide-react";

import { getCommandCentrePosture, getProactiveAssessment } from "../../api/cyberhunter";
import type { StreamStatusState } from "../../hooks/useSocStream";
import {
  EnvironmentBadge,
  IncidentStatusBadge,
  SeverityBadge
} from "../Badge";

interface CommandCentreViewProps {
  stream: StreamStatusState;
  onNavigate: (view: string) => void;
  onSelectIncident: (incidentId: string) => void;
}

export function CommandCentreView({
  stream,
  onNavigate,
  onSelectIncident
}: CommandCentreViewProps) {
  const postureQuery = useQuery({
    queryKey: ["soc-posture"],
    queryFn: getCommandCentrePosture,
    refetchInterval: 15_000
  });

  const proactiveQuery = useQuery({
    queryKey: ["proactive-assessment"],
    queryFn: () => getProactiveAssessment(24),
    refetchInterval: 20_000
  });

  const posture = postureQuery.data;
  const proactive = proactiveQuery.data;

  const postureTone =
    posture?.security_posture === "critical"
      ? "border-red-700/60 bg-red-950/30 text-red-300"
      : posture?.security_posture === "elevated"
        ? "border-amber-700/60 bg-amber-950/30 text-amber-300"
        : "border-cyan-700/60 bg-cyan-950/20 text-cyan-300";

  const envCounts = posture?.environment_breakdown ?? {};
  const clsCounts = posture?.classification_breakdown ?? {};
  const catEntries = Object.entries(posture?.attack_category_breakdown ?? {}).sort(
    (a, b) => b[1] - a[1]
  );

  return (
    <div className="space-y-4">
      {/* Top Security Posture & Pipeline Telemetry Bar */}
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <div className={`soc-panel p-4 ${postureTone}`}>
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-bold uppercase tracking-wider opacity-85">
              Security Posture
            </span>
            <ShieldAlert size={16} />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-bold uppercase tracking-wide">
              {posture?.security_posture ?? (postureQuery.isLoading ? "Loading" : "Unknown")}
            </span>
            <span className="font-mono text-sm font-semibold tabular-nums">
              {posture?.posture_score ?? "--"}/100
            </span>
          </div>
          <p className="mt-1 text-[11px] opacity-80">
            Engine: {posture?.detection_engine_health ?? "--"} | Emergency Stop:{" "}
            {posture?.emergency_stop_active ? "ENGAGED" : "DISARMED"}
          </p>
        </div>

        <div className="soc-panel p-4">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[11px] font-bold uppercase tracking-wider">
              Active Incidents &amp; Alerts
            </span>
            <AlertOctagon size={16} className="text-red-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-4 tabular-nums">
            <span className="text-2xl font-bold text-slate-100">
              {posture?.active_incidents ?? 0}
            </span>
            <span className="text-xs text-red-400 font-semibold">
              {posture?.critical_alerts ?? 0} Critical
            </span>
            <span className="text-xs text-orange-400 font-semibold">
              {posture?.high_alerts ?? 0} High
            </span>
          </div>
          <p className="mt-1 text-[11px] text-slate-400">
            {posture?.unresolved_investigations ?? 0} open case investigations |{" "}
            {posture?.pending_response_approvals ?? 0} pending approvals
          </p>
        </div>

        <div className="soc-panel p-4">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[11px] font-bold uppercase tracking-wider">
              Telemetry &amp; Endpoints
            </span>
            <Server size={16} className="text-cyan-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-4 tabular-nums">
            <span className="text-2xl font-bold text-slate-100">
              {posture?.total_security_events ?? 0}
            </span>
            <span className="text-xs text-cyan-400 font-semibold">
              {posture?.monitored_endpoints ?? 0} Hosts
            </span>
            <span className="text-xs text-blue-400 font-semibold">
              {posture?.blocked_connections ?? 0} Blocked
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5 text-[10px] text-slate-400">
            <span>Live: {envCounts.live ?? 0}</span>
            <span>| Historical: {envCounts.historical ?? 0}</span>
            <span>| Simulated: {envCounts.simulated ?? 0}</span>
            <span>| Test: {envCounts.test ?? 0}</span>
          </div>
        </div>

        <div className="soc-panel p-4">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-[11px] font-bold uppercase tracking-wider">
              Pipeline Stream Health
            </span>
            <Radio size={16} className={stream.status === "connected" ? "text-cyan-400" : "text-red-400"} />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-lg font-bold uppercase text-slate-100">{stream.status}</span>
            <span className="font-mono text-xs text-slate-300 tabular-nums">
              {stream.lastLatencyMs !== null ? `${stream.lastLatencyMs} ms` : "No telemetry yet"}
            </span>
          </div>
          <p className="mt-1 text-[11px] text-slate-400">
            Last ingest:{" "}
            {stream.lastIngestionAt
              ? new Date(stream.lastIngestionAt).toLocaleTimeString()
              : "Awaiting events"}
          </p>
        </div>
      </div>

      {/* Classification Breakdown + Attack Category Distribution + Proactive Early Warnings */}
      <div className="grid gap-4 xl:grid-cols-3">
        <section className="soc-panel">
          <header className="soc-panel-header">
            <div className="flex items-center gap-2">
              <Activity size={14} className="text-cyan-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Event Confidence &amp; Attack Categories
              </h3>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("live-attacks")}
              className="text-[11px] font-semibold text-cyan-400 hover:underline"
            >
              Open Live Monitor
            </button>
          </header>
          <div className="space-y-3 p-4">
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="rounded border border-line bg-panel p-2.5">
                <span className="text-[10px] uppercase text-slate-400">Confirmed Incidents</span>
                <p className="mt-0.5 text-lg font-bold text-red-400 tabular-nums">
                  {clsCounts.confirmed_incident ?? 0}
                </p>
              </div>
              <div className="rounded border border-line bg-panel p-2.5">
                <span className="text-[10px] uppercase text-slate-400">Potential Attacks</span>
                <p className="mt-0.5 text-lg font-bold text-orange-400 tabular-nums">
                  {clsCounts.potential_attack ?? 0}
                </p>
              </div>
              <div className="rounded border border-line bg-panel p-2.5">
                <span className="text-[10px] uppercase text-slate-400">Suspicious Activity</span>
                <p className="mt-0.5 text-lg font-bold text-amber-300 tabular-nums">
                  {clsCounts.suspicious_activity ?? 0}
                </p>
              </div>
              <div className="rounded border border-line bg-panel p-2.5">
                <span className="text-[10px] uppercase text-slate-400">Observed Events</span>
                <p className="mt-0.5 text-lg font-bold text-slate-200 tabular-nums">
                  {clsCounts.observed_event ?? 0}
                </p>
              </div>
            </div>

            <div className="space-y-1.5 border-t border-line pt-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                Detected Categories
              </p>
              {catEntries.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No security events recorded yet. Ingest telemetry or run a host scan.
                </p>
              ) : (
                catEntries.slice(0, 6).map(([cat, count]) => {
                  const total = Math.max(posture?.total_security_events ?? 1, 1);
                  const pct = Math.min(100, Math.round((count / total) * 100));
                  return (
                    <div key={cat} className="space-y-0.5 text-xs">
                      <div className="flex justify-between text-slate-300">
                        <span className="capitalize">{cat.replace(/_/g, " ")}</span>
                        <span className="font-mono tabular-nums">{count}</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded bg-slate-800">
                        <div className="h-full bg-cyan-500" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </section>

        {/* Proactive Developing Threat Chains */}
        <section className="soc-panel">
          <header className="soc-panel-header">
            <div className="flex items-center gap-2">
              <Cpu size={14} className="text-blue-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Proactive Developing Threats
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              {proactive?.active_chains.length ?? 0} chains / {proactive?.anomalies.length ?? 0} anomalies
            </span>
          </header>
          <div className="max-h-80 divide-y divide-line overflow-y-auto">
            {proactive?.active_chains.length ? (
              proactive.active_chains.map((chain) => (
                <article key={chain.chain_id} className="p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-100">
                      {chain.target_entity}
                    </span>
                    <SeverityBadge value={chain.risk_level} />
                  </div>
                  <p className="mt-1 text-slate-300">{chain.explanation}</p>
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {chain.stages_observed.map((stage) => (
                      <span
                        key={stage}
                        className="rounded border border-blue-800/60 bg-blue-950/40 px-1.5 py-0.5 text-[10px] text-blue-300"
                      >
                        {stage}
                      </span>
                    ))}
                    <span className="ml-auto font-mono text-[10px] text-slate-400">
                      Risk {chain.cumulative_risk_score}/100 ({chain.confidence}% conf)
                    </span>
                  </div>
                </article>
              ))
            ) : (
              <div className="p-4 text-xs text-slate-400">
                No multi-stage developing intrusion chains detected in the last 24h.
              </div>
            )}

            {proactive?.anomalies.map((anom, idx) => (
              <article key={`${anom.anomaly_type}-${idx}`} className="bg-panel/40 p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-amber-300">
                    {anom.anomaly_type.replace(/_/g, " ")}
                  </span>
                  <span className="font-mono text-[10px] text-slate-400">{anom.entity}</span>
                </div>
                <p className="mt-1 text-slate-300">{anom.detail}</p>
              </article>
            ))}
          </div>
        </section>

        {/* Collector Health & Threat Intel Updates */}
        <section className="soc-panel">
          <header className="soc-panel-header">
            <div className="flex items-center gap-2">
              <Database size={14} className="text-cyan-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                Data Collection &amp; Intel Feed Health
              </h3>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("intel")}
              className="text-[11px] font-semibold text-cyan-400 hover:underline"
            >
              Intel Centre
            </button>
          </header>
          <div className="space-y-3 p-4 text-xs">
            <div>
              <p className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                Telemetry Collector Adapters
              </p>
              {posture?.source_health.length ? (
                <div className="space-y-1.5">
                  {posture.source_health.map((src) => (
                    <div
                      key={src.source_name}
                      className="flex items-center justify-between rounded border border-line bg-panel px-2.5 py-1.5"
                    >
                      <div>
                        <span className="font-mono font-semibold text-slate-200">
                          {src.source_name}
                        </span>
                        <span className="ml-2 text-[10px] text-slate-400">
                          {src.events_ingested} events
                        </span>
                      </div>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          src.status === "healthy"
                            ? "bg-emerald-950/60 text-emerald-300"
                            : "bg-red-950/60 text-red-300"
                        }`}
                      >
                        {src.status}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-slate-500">
                  No collector ingestion recorded yet. Upload logs or send telemetry via API.
                </p>
              )}
            </div>

            <div className="border-t border-line pt-3">
              <p className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                Recent Threat Intelligence Lookups
              </p>
              {posture?.recent_threat_intel_updates.length ? (
                <div className="space-y-1">
                  {posture.recent_threat_intel_updates.slice(0, 5).map((item, idx) => (
                    <div
                      key={`${item.value}-${item.provider}-${idx}`}
                      className="flex items-center justify-between text-[11px]"
                    >
                      <span className="truncate font-mono text-slate-200">{item.value}</span>
                      <span className="ml-2 shrink-0 text-slate-400">
                        {item.provider}: <strong className="text-cyan-300">{item.verdict}</strong>
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-slate-500">No cached indicator enrichments yet.</p>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Recent Incidents Table */}
      <section className="soc-panel overflow-hidden">
        <header className="soc-panel-header">
          <div className="flex items-center gap-2">
            <ShieldCheck size={14} className="text-blue-400" />
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
              Active &amp; Recent Security Incidents
            </h3>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate("response")}
              className="inline-flex items-center gap-1 rounded border border-line bg-panel px-2.5 py-1 text-[11px] font-semibold text-slate-200 hover:border-cyan-500/50"
            >
              <Lock size={11} /> Response Centre ({posture?.pending_response_approvals ?? 0} pending)
            </button>
            <button
              type="button"
              onClick={() => onNavigate("incidents")}
              className="text-[11px] font-semibold text-cyan-400 hover:underline"
            >
              View All Incidents
            </button>
          </div>
        </header>
        <div className="overflow-x-auto">
          <table className="soc-table">
            <thead>
              <tr>
                <th>Incident ID</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Environment</th>
                <th>Risk</th>
                <th>MITRE</th>
                <th>Last Observed</th>
              </tr>
            </thead>
            <tbody>
              {!posture?.recent_incidents.length ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-slate-500">
                    No correlated incidents recorded yet.
                  </td>
                </tr>
              ) : (
                posture.recent_incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    className="cursor-pointer"
                    onClick={() => {
                      onSelectIncident(inc.id);
                      onNavigate("incidents");
                    }}
                  >
                    <td className="font-mono font-semibold text-cyan-400">{inc.incident_key}</td>
                    <td className="font-medium text-slate-100">{inc.title}</td>
                    <td>
                      <SeverityBadge value={inc.severity} />
                    </td>
                    <td>
                      <IncidentStatusBadge value={inc.status} />
                    </td>
                    <td>
                      <EnvironmentBadge value={inc.environment} />
                    </td>
                    <td className="font-mono tabular-nums text-slate-200">{inc.risk_score}/100</td>
                    <td className="font-mono text-xs text-blue-300">
                      {inc.mitre_techniques.join(", ") || "-"}
                    </td>
                    <td className="text-xs text-slate-400 tabular-nums">
                      {new Date(inc.last_observed_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
