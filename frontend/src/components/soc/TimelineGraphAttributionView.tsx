import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertCircle, Clock, GitFork, Scale } from "lucide-react";

import {
  getAttackGraph,
  getProbabilisticAttribution,
  getSocTimeline,
  listIncidents
} from "../../api/cyberhunter";
import type { GraphNode, GraphRelationship } from "../../types/cyberhunter";

interface TimelineGraphAttributionViewProps {
  mode: "timeline" | "graph" | "attribution";
  activeCaseId: string | null;
}

const NODE_COLORS: Record<string, string> = {
  SecurityEvent: "#ef4444",
  IP: "#3b82f6",
  Host: "#06b6d4",
  User: "#f59e0b",
  Process: "#a855f7",
  Domain: "#10b981",
  File: "#f97316",
  MITRE: "#ec4899",
  Incident: "#f43f5e"
};

export function TimelineGraphAttributionView({
  mode,
  activeCaseId
}: TimelineGraphAttributionViewProps) {
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>("");
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  const incidentsQuery = useQuery({
    queryKey: ["incidents"],
    queryFn: () => listIncidents()
  });

  const effectiveIncidentId = selectedIncidentId || incidentsQuery.data?.[0]?.id || "";

  const timelineQuery = useQuery({
    queryKey: ["soc-timeline", selectedIncidentId, activeCaseId],
    queryFn: () =>
      getSocTimeline({
        incidentId: selectedIncidentId || undefined,
        caseId: !selectedIncidentId && activeCaseId ? activeCaseId : undefined
      }),
    enabled: mode === "timeline"
  });

  const graphQuery = useQuery({
    queryKey: ["soc-attack-graph", selectedIncidentId, activeCaseId],
    queryFn: () =>
      getAttackGraph({
        incidentId: selectedIncidentId || undefined,
        caseId: !selectedIncidentId && activeCaseId ? activeCaseId : undefined
      }),
    enabled: mode === "graph"
  });

  const attributionQuery = useQuery({
    queryKey: ["soc-attribution", effectiveIncidentId, activeCaseId],
    queryFn: () =>
      getProbabilisticAttribution({
        incidentId: effectiveIncidentId || undefined,
        caseId: !effectiveIncidentId && activeCaseId ? activeCaseId : undefined
      }),
    enabled: mode === "attribution" && Boolean(effectiveIncidentId || activeCaseId)
  });

  const graphPositions = useMemo(() => {
    const nodes = graphQuery.data?.nodes ?? [];
    const map = new Map<string, { x: number; y: number }>();
    if (!nodes.length) return map;
    const cols = Math.max(2, Math.ceil(Math.sqrt(nodes.length * 1.4)));
    const rows = Math.ceil(nodes.length / cols);
    const xStep = 740 / Math.max(cols - 1, 1);
    const yStep = 340 / Math.max(rows - 1, 1);
    nodes.forEach((n, i) => {
      map.set(n.id, {
        x: 60 + (i % cols) * xStep,
        y: 50 + Math.floor(i / cols) * yStep
      });
    });
    return map;
  }, [graphQuery.data?.nodes]);

  const scopeSelector = (
    <div className="soc-panel flex flex-wrap items-center justify-between gap-3 p-3 text-xs">
      <div className="flex items-center gap-2 text-slate-300">
        <span className="font-semibold uppercase tracking-wider text-slate-400">Scope:</span>
        <select
          value={selectedIncidentId}
          onChange={(e) => {
            setSelectedIncidentId(e.target.value);
            setSelectedNode(null);
          }}
          className="rounded border border-line px-2.5 py-1.5"
        >
          <option value="">
            {mode === "attribution"
              ? effectiveIncidentId
                ? `Auto-selected Incident (${effectiveIncidentId.slice(0, 8)})`
                : "Select Incident or Case"
              : "All Correlated Telemetry / Active Case"}
          </option>
          {(incidentsQuery.data ?? []).map((inc) => (
            <option key={inc.id} value={inc.id}>
              {inc.incident_key} - {inc.title}
            </option>
          ))}
        </select>
      </div>
      <span className="text-[11px] text-slate-400">
        Generated strictly from persisted security events, evidence, and correlated entities.
      </span>
    </div>
  );

  if (mode === "timeline") {
    const events = timelineQuery.data ?? [];
    return (
      <div className="space-y-4">
        {scopeSelector}
        <section className="soc-panel p-4">
          <div className="mb-3 flex items-center gap-2 border-b border-line pb-2">
            <Clock size={14} className="text-cyan-400" />
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
              Chronological Multi-Source Attack Timeline ({events.length} events)
            </h3>
          </div>
          {!events.length ? (
            <p className="py-6 text-center text-xs text-slate-500">
              No chronological events recorded for the selected scope.
            </p>
          ) : (
            <ol className="space-y-3 border-l border-cyan-800/60 pl-4">
              {events.map((ev) => (
                <li key={`${ev.stream}-${ev.id}`} className="relative rounded border border-line bg-panel p-3 text-xs">
                  <span className="absolute -left-[21px] top-4 h-2.5 w-2.5 rounded-full border-2 border-[#080b10] bg-cyan-400" />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-cyan-300 tabular-nums">
                      {new Date(ev.occurred_at).toLocaleString()}
                    </span>
                    <div className="flex items-center gap-2 text-[10px] uppercase">
                      <span className="rounded border border-line bg-surface px-1.5 py-0.5 text-slate-300">
                        {ev.stream.replace("_", " ")}
                      </span>
                      {ev.mitre_technique_id ? (
                        <span className="rounded border border-blue-700/60 bg-blue-950/50 px-1.5 py-0.5 font-mono text-blue-300">
                          {ev.mitre_technique_id}
                        </span>
                      ) : null}
                      <span className="text-slate-400">{ev.source}</span>
                    </div>
                  </div>
                  <p className="mt-1 font-semibold text-slate-100">{ev.title}</p>
                  <p className="mt-0.5 text-slate-400">{ev.detail}</p>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    );
  }

  if (mode === "graph") {
    const nodes = graphQuery.data?.nodes ?? [];
    const rels = graphQuery.data?.relationships ?? [];
    const connectedRels: GraphRelationship[] = selectedNode
      ? rels.filter((r) => r.source === selectedNode.id || r.target === selectedNode.id)
      : [];

    return (
      <div className="space-y-4">
        {scopeSelector}
        <div className="grid gap-4 xl:grid-cols-[1fr_320px]">
          <section className="soc-panel overflow-hidden">
            <header className="soc-panel-header">
              <div className="flex items-center gap-2">
                <GitFork size={14} className="text-cyan-400" />
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200">
                  Evidence-Derived Attack Relationship Graph ({nodes.length} nodes, {rels.length} edges)
                </h3>
              </div>
              <div className="flex flex-wrap gap-2 text-[10px]">
                {Object.entries(NODE_COLORS).map(([type, color]) => (
                  <span key={type} className="inline-flex items-center gap-1 text-slate-300">
                    <i className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} />
                    {type}
                  </span>
                ))}
              </div>
            </header>
            <div className="overflow-auto bg-[#070a0f] p-2">
              {!nodes.length ? (
                <p className="py-16 text-center text-xs text-slate-500">
                  No correlated entities available to construct an attack graph.
                </p>
              ) : (
                <svg viewBox="0 0 860 440" className="h-[440px] w-full min-w-[700px]">
                  {rels.map((edge) => {
                    const s = graphPositions.get(edge.source);
                    const t = graphPositions.get(edge.target);
                    if (!s || !t) return null;
                    const active =
                      !selectedNode ||
                      edge.source === selectedNode.id ||
                      edge.target === selectedNode.id;
                    return (
                      <g key={edge.id} opacity={active ? 0.85 : 0.15}>
                        <line
                          x1={s.x}
                          y1={s.y}
                          x2={t.x}
                          y2={t.y}
                          stroke={active && selectedNode ? "#06b6d4" : "#334155"}
                          strokeWidth={active && selectedNode ? 1.8 : 1}
                        />
                        {selectedNode && active ? (
                          <text
                            x={(s.x + t.x) / 2}
                            y={(s.y + t.y) / 2 - 4}
                            fill="#94a3b8"
                            fontSize="8"
                            textAnchor="middle"
                          >
                            {edge.type}
                          </text>
                        ) : null}
                      </g>
                    );
                  })}
                  {nodes.map((node) => {
                    const pos = graphPositions.get(node.id);
                    if (!pos) return null;
                    const isSel = selectedNode?.id === node.id;
                    const color = NODE_COLORS[node.type] ?? "#64748b";
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        onClick={() => setSelectedNode(isSel ? null : node)}
                        className="cursor-pointer"
                      >
                        <circle
                          r={isSel ? 17 : 13}
                          fill={color}
                          stroke={isSel ? "#ffffff" : "#080b10"}
                          strokeWidth={isSel ? 2.5 : 2}
                        />
                        <text
                          y={24}
                          fill="#cbd5e1"
                          fontSize="9"
                          textAnchor="middle"
                          fontWeight={600}
                        >
                          {node.label.length > 22 ? `${node.label.slice(0, 19)}...` : node.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              )}
            </div>
          </section>

          <aside className="soc-panel p-4 text-xs">
            <h4 className="border-b border-line pb-2 text-xs font-bold uppercase tracking-wider text-slate-200">
              Entity Inspector
            </h4>
            {selectedNode ? (
              <div className="mt-3 space-y-3">
                <div>
                  <span className="text-[10px] uppercase text-cyan-400">{selectedNode.type}</span>
                  <p className="font-mono font-semibold text-slate-100 break-all">
                    {selectedNode.label}
                  </p>
                </div>
                <pre className="rounded border border-line bg-panel p-2 text-[11px] text-slate-300 overflow-x-auto">
                  {JSON.stringify(selectedNode.properties, null, 2)}
                </pre>
                <div>
                  <p className="mb-1 text-[10px] font-bold uppercase text-slate-400">
                    Connected Edges ({connectedRels.length})
                  </p>
                  <ul className="space-y-1 text-[11px] text-slate-300">
                    {connectedRels.map((r) => (
                      <li key={r.id} className="rounded border border-line bg-panel px-2 py-1">
                        <strong>{r.type}</strong>: {r.source === selectedNode.id ? r.target : r.source}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : (
              <p className="mt-4 text-slate-400">
                Select any node in the attack graph to inspect its properties and connected attack paths.
              </p>
            )}
          </aside>
        </div>
      </div>
    );
  }

  // Probabilistic Attribution View (Module H)
  const attr = attributionQuery.data;
  return (
    <div className="space-y-4">
      {scopeSelector}
      {!effectiveIncidentId && !activeCaseId ? (
        <div className="soc-panel p-8 text-center text-xs text-slate-400">
          Select an incident or case to run probabilistic threat cluster attribution.
        </div>
      ) : attr ? (
        <div className="space-y-4">
          <div className="rounded border border-amber-700/60 bg-amber-950/30 p-3 text-xs text-amber-200 flex items-start gap-2.5">
            <AlertCircle size={16} className="mt-0.5 shrink-0 text-amber-400" />
            <div>
              <strong>Epistemic Uncertainty Notice ({attr.methodology}):</strong>{" "}
              {attr.uncertainty_notice}
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            {attr.candidates.length === 0 ? (
              <div className="soc-panel p-6 text-xs text-slate-400 lg:col-span-2">
                Insufficient correlated TTPs or multi-indicator evidence to propose candidate threat clusters.
              </div>
            ) : (
              attr.candidates.map((cand) => (
                <article key={cand.cluster_id} className="soc-panel p-4 space-y-3 text-xs">
                  <div className="flex items-start justify-between gap-2 border-b border-line pb-2.5">
                    <div>
                      <span className="font-mono text-[10px] text-cyan-400">{cand.cluster_id}</span>
                      <h4 className="text-sm font-bold text-slate-100">{cand.cluster_name}</h4>
                    </div>
                    <div className="text-right">
                      <span className="font-mono text-lg font-bold text-cyan-300 tabular-nums">
                        {Math.round(cand.probability * 100)}%
                      </span>
                      <p className="text-[10px] uppercase text-slate-400">
                        {cand.confidence_level} confidence
                      </p>
                    </div>
                  </div>

                  <div>
                    <p className="text-[10px] font-bold uppercase text-emerald-400">
                      Supporting Evidence
                    </p>
                    <ul className="mt-1 list-disc pl-4 space-y-1 text-slate-300">
                      {cand.supporting_evidence.map((s) => (
                        <li key={s}>{s}</li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <p className="text-[10px] font-bold uppercase text-amber-400">
                      Contradictory Evidence &amp; Gaps
                    </p>
                    <ul className="mt-1 list-disc pl-4 space-y-1 text-slate-300">
                      {cand.contradictory_evidence.length ? (
                        cand.contradictory_evidence.map((c) => <li key={c}>{c}</li>)
                      ) : (
                        <li>No direct contradictions identified in current scope.</li>
                      )}
                    </ul>
                  </div>

                  <div className="flex flex-wrap justify-between gap-2 border-t border-line pt-2 text-[11px] text-slate-400">
                    <span>TTPs: {cand.ttp_overlaps.join(", ") || "None"}</span>
                    <span>Source Reliability: {cand.source_reliability}/100</span>
                  </div>
                </article>
              ))
            )}
          </div>

          <section className="soc-panel p-4 text-xs">
            <div className="mb-2 flex items-center gap-2">
              <Scale size={14} className="text-blue-400" />
              <h4 className="font-bold uppercase tracking-wider text-slate-200">
                Alternative Benign &amp; Non-Targeted Explanations
              </h4>
            </div>
            <ul className="list-disc space-y-1 pl-5 text-slate-300">
              {attr.alternative_explanations.map((alt) => (
                <li key={alt}>{alt}</li>
              ))}
            </ul>
          </section>
        </div>
      ) : null}
    </div>
  );
}
