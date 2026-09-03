import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Check,
  Clipboard,
  Download,
  RefreshCw,
  Search,
  ShieldAlert,
  UsersRound
} from "lucide-react";

import { getCaseInsights } from "../api/cyberhunter";
import type {
  AgentConsensus,
  AgentConsensusMember,
  CaseInsights,
  EvidenceChainStep,
  GraphNode,
  GraphRelationship,
  TimelineEvent
} from "../types/cyberhunter";
import "./InvestigationInsights.css";

interface InvestigationInsightsProps {
  caseId: string;
  onError?: (error: unknown) => void;
  onEvidenceSelect?: (evidenceId: string) => void;
}

interface InvestigationInsightsViewProps {
  insights: CaseInsights;
  isRefreshing?: boolean;
  onRefresh?: () => void;
  onEvidenceSelect?: (evidenceId: string) => void;
}

type CopyState = "idle" | "copied" | "failed";

const verdictLabels: Record<AgentConsensusMember["verdict"], string> = {
  agree: "Supports assessment",
  review: "Needs review",
  insufficient_data: "Insufficient data"
};

const graphPalette = ["#2fe6b8", "#5bbcff", "#f4c95d", "#ff8994", "#b89cff", "#75dd7b"];

function clampScore(score: number): number {
  if (!Number.isFinite(score)) return 0;
  return Math.max(0, Math.min(100, Math.round(score)));
}

function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "Time unavailable";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function scoreTone(score: number): "low" | "medium" | "high" | "critical" {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 35) return "medium";
  return "low";
}

async function copyText(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  const copied = document.execCommand("copy");
  textarea.remove();
  if (!copied) throw new Error("Clipboard permission was denied");
}

function evidenceChainText(insights: CaseInsights): string {
  const lines = [
    `CyberHunter evidence chain - case ${insights.case_id}`,
    `Generated: ${insights.generated_at}`,
    `Confidence: ${insights.confidence_score}% (${insights.confidence_label})`,
    `Threat score: ${insights.threat_score}/100 (${insights.threat_level})`,
    `Agent consensus: ${insights.agent_consensus.agreeing_agents}/${insights.agent_consensus.total_agents}`,
    `Consensus proposition: ${insights.agent_consensus.proposition}`,
    ""
  ];

  for (const step of insights.reasoning_trace) {
    lines.push(`${step.step}. ${step.title} - ${step.description}`);
    lines.push(`   Producer: ${step.agent_name}`);
    if (step.evidence_ids.length) lines.push(`   Evidence: ${step.evidence_ids.join(", ")}`);
  }

  return lines.join("\n");
}

export function InvestigationInsights({
  caseId,
  onError,
  onEvidenceSelect
}: InvestigationInsightsProps) {
  const query = useQuery({
    queryKey: ["investigation-insights", caseId],
    queryFn: () => getCaseInsights(caseId),
    staleTime: 30_000
  });

  async function refresh() {
    try {
      const result = await query.refetch();
      if (result.error) onError?.(result.error);
    } catch (error) {
      onError?.(error);
    }
  }

  if (query.isPending) {
    return (
      <section className="insights-shell insights-state" aria-busy="true">
        <div className="insights-spinner" aria-hidden="true" />
        <p>Building evidence-backed investigation readout...</p>
      </section>
    );
  }

  if (query.isError || !query.data) {
    return (
      <section className="insights-shell insights-state insights-state-error" role="alert">
        <ShieldAlert size={22} aria-hidden="true" />
        <div>
          <strong>Investigation insights are unavailable</strong>
          <p>The underlying evidence was not changed. Refresh to retry the read-only analysis.</p>
        </div>
        <button type="button" className="insights-button" onClick={() => void refresh()}>
          <RefreshCw size={15} aria-hidden="true" /> Retry
        </button>
      </section>
    );
  }

  return (
    <InvestigationInsightsView
      insights={query.data}
      isRefreshing={query.isFetching}
      onRefresh={() => void refresh()}
      onEvidenceSelect={onEvidenceSelect}
    />
  );
}

export function InvestigationInsightsView({
  insights,
  isRefreshing = false,
  onRefresh,
  onEvidenceSelect
}: InvestigationInsightsViewProps) {
  const [copyState, setCopyState] = useState<CopyState>("idle");
  const [timelineFilter, setTimelineFilter] = useState("all");
  const eventTypes = useMemo(
    () => Array.from(new Set(insights.timeline.map((event) => event.event_type))).sort(),
    [insights.timeline]
  );
  const filteredTimeline = useMemo(
    () =>
      [...insights.timeline]
        .filter((event) => timelineFilter === "all" || event.event_type === timelineFilter)
        .sort((left, right) => Date.parse(left.occurred_at) - Date.parse(right.occurred_at)),
    [insights.timeline, timelineFilter]
  );

  function exportSnapshot() {
    const blob = new Blob([JSON.stringify(insights, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `cyberhunter-insights-${insights.case_id.slice(0, 8)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function copyChain() {
    try {
      await copyText(evidenceChainText(insights));
      setCopyState("copied");
      window.setTimeout(() => setCopyState("idle"), 2400);
    } catch {
      setCopyState("failed");
      window.setTimeout(() => setCopyState("idle"), 3200);
    }
  }

  return (
    <div className="insights-shell">
      <header className="insights-header">
        <div>
          <p className="insights-eyebrow">Evidence-backed assessment</p>
          <h2>Investigation intelligence</h2>
          <p>
            Generated {formatTimestamp(insights.generated_at)} | Method {insights.methodology.version}
          </p>
        </div>
        <div className="insights-actions" aria-label="Investigation insight actions">
          <button
            type="button"
            className="insights-button"
            onClick={onRefresh}
            disabled={!onRefresh || isRefreshing}
          >
            <RefreshCw className={isRefreshing ? "is-spinning" : ""} size={15} aria-hidden="true" />
            {isRefreshing ? "Refreshing" : "Refresh"}
          </button>
          <button type="button" className="insights-button" onClick={() => void copyChain()}>
            {copyState === "copied" ? <Check size={15} aria-hidden="true" /> : <Clipboard size={15} aria-hidden="true" />}
            {copyState === "copied" ? "Copied" : copyState === "failed" ? "Copy failed" : "Copy chain"}
          </button>
          <button type="button" className="insights-button insights-button-primary" onClick={exportSnapshot}>
            <Download size={15} aria-hidden="true" /> Export JSON
          </button>
        </div>
      </header>

      <p className="insights-live-status" role="status" aria-live="polite">
        {copyState === "copied"
          ? "The high-level evidence chain was copied to your clipboard."
          : copyState === "failed"
            ? "The browser blocked clipboard access. Export the JSON snapshot instead."
            : ""}
      </p>

      <section className="insights-metrics" aria-label="Investigation scores">
        <ScoreGauge
          label="Confidence score"
          score={insights.confidence_score}
          suffix="%"
          tone="confidence"
          detail={insights.confidence_label}
        />
        <ScoreGauge
          label="Threat score"
          score={insights.threat_score}
          suffix="/100"
          tone={scoreTone(insights.threat_score)}
          detail={insights.threat_level}
        />
        <article className="insight-metric-card insight-consensus-card">
          <div className="insight-metric-label">
            <UsersRound size={15} aria-hidden="true" /> Agent consensus
          </div>
          <p className="insight-consensus-value">
            <strong>{insights.agent_consensus.agreeing_agents}</strong>
            <span>/{insights.agent_consensus.total_agents} agree</span>
          </p>
          <div
            className="insight-progress"
            role="progressbar"
            aria-label={`Module support for: ${insights.agent_consensus.proposition}`}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={clampScore(insights.agent_consensus.percentage)}
          >
            <span style={{ width: `${clampScore(insights.agent_consensus.percentage)}%` }} />
          </div>
          <p>{clampScore(insights.agent_consensus.percentage)}% support the published proposition</p>
        </article>
        <article className="insight-metric-card insight-coverage-card">
          <div className="insight-metric-label">MITRE ATT&amp;CK coverage</div>
          <p className="insight-coverage-value">{insights.mitre_techniques.length}</p>
          <p>named {insights.mitre_techniques.length === 1 ? "technique" : "techniques"} mapped to case evidence</p>
          <div className="insight-tactic-row">
            {Array.from(new Set(insights.mitre_techniques.map((item) => item.tactic))).slice(0, 4).map((tactic) => (
              <span key={tactic}>{tactic}</span>
            ))}
          </div>
        </article>
      </section>

      <div className="insights-two-column">
        <ReasoningTrace
          steps={insights.reasoning_trace}
          onEvidenceSelect={onEvidenceSelect}
          onCopy={() => void copyChain()}
        />
        <ConsensusPanel consensus={insights.agent_consensus} />
      </div>

      <div className="insights-two-column insights-two-column-wide">
        <section className="insight-panel">
          <PanelHeading
            eyebrow="Case-specific coverage"
            title="MITRE ATT&CK findings"
            meta={`${insights.mitre_techniques.length} mapped`}
          />
          <div className="insight-mitre-list">
            {insights.mitre_techniques.length ? insights.mitre_techniques.map((technique) => (
              <article key={technique.technique_id} className="insight-mitre-card">
                <div className="insight-mitre-title">
                  <span>{technique.tactic}</span>
                  <strong>{technique.technique_id}</strong>
                </div>
                <h4>{technique.name}</h4>
                <p>{technique.rationale || technique.description}</p>
                <footer>
                  <span>Confidence {clampScore(technique.confidence)}%</span>
                  <EvidenceReferences ids={technique.evidence_ids} onSelect={onEvidenceSelect} />
                </footer>
              </article>
            )) : <EmptyState text="No case-specific technique has been mapped yet." />}
          </div>
        </section>

        <section className="insight-panel">
          <PanelHeading
            eyebrow="Audit trail"
            title="Evidence provenance"
            meta={`${insights.evidence_provenance.length} records`}
          />
          <div className="insight-evidence-list">
            {insights.evidence_provenance.length ? insights.evidence_provenance.map((evidence) => {
              const content = (
                <>
                  <div className="insight-evidence-heading">
                    <strong>{evidence.summary}</strong>
                    <span>{clampScore(evidence.confidence)}%</span>
                  </div>
                  <p>
                    <b>{evidence.producer_agent ?? "Unknown producer"}</b>
                    {evidence.producer_attribution === "inferred_from_source"
                      ? " (inferred from source)"
                      : evidence.producer_attribution === "unknown"
                        ? " (not attributed)"
                        : ""}
                    {" | "}{evidence.source}
                  </p>
                  <small>{formatTimestamp(evidence.observed_at ?? evidence.created_at)} | {evidence.evidence_id.slice(0, 12)}</small>
                </>
              );
              return onEvidenceSelect ? (
                <button
                  type="button"
                  key={evidence.evidence_id}
                  className="insight-evidence-row is-clickable"
                  onClick={() => onEvidenceSelect(evidence.evidence_id)}
                >
                  {content}
                </button>
              ) : (
                <article key={evidence.evidence_id} className="insight-evidence-row">{content}</article>
              );
            }) : <EmptyState text="No evidence provenance records are available." />}
          </div>
        </section>
      </div>

      <section className="insight-panel">
        <div className="insight-panel-heading insight-panel-heading-controls">
          <div>
            <p>Telemetry and analyst-workflow chronology</p>
            <h3>Case and attack timeline</h3>
          </div>
          <label className="insight-filter-label">
            <span>Event type</span>
            <select value={timelineFilter} onChange={(event) => setTimelineFilter(event.target.value)}>
              <option value="all">All events ({insights.timeline.length})</option>
              {eventTypes.map((eventType) => <option key={eventType} value={eventType}>{eventType}</option>)}
            </select>
          </label>
        </div>
        <AttackTimeline events={filteredTimeline} onEvidenceSelect={onEvidenceSelect} />
      </section>

      <KnowledgeGraph graph={insights.knowledge_graph} />

      <footer className="insights-methodology">
        <strong>How this was calculated</strong>
        <p>{insights.methodology.description}</p>
        <span>Data freshness: {formatTimestamp(insights.methodology.data_freshness)}</span>
        {insights.threat_factors.length ? (
          <div className="insight-threat-factors">
            <strong>Threat score drivers</strong>
            <ul>{insights.threat_factors.map((factor) => <li key={factor}>{factor}</li>)}</ul>
          </div>
        ) : null}
        <div className="insight-factor-list">
          {insights.confidence_factors.map((factor) => (
            <details key={factor.label}>
              <summary>{factor.label} <span>+{factor.contribution}</span></summary>
              <p>{factor.detail}</p>
            </details>
          ))}
        </div>
      </footer>
    </div>
  );
}

function ScoreGauge({
  label,
  score,
  suffix,
  detail,
  tone
}: {
  label: string;
  score: number;
  suffix: string;
  detail: string;
  tone: "confidence" | "low" | "medium" | "high" | "critical";
}) {
  const value = clampScore(score);
  return (
    <article className={`insight-metric-card insight-gauge-card is-${tone}`}>
      <div
        className="insight-gauge"
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={value}
      >
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle className="insight-gauge-track" cx="60" cy="60" r="50" pathLength="100" />
          <circle
            className="insight-gauge-value"
            cx="60"
            cy="60"
            r="50"
            pathLength="100"
            strokeDasharray={`${value} ${100 - value}`}
          />
        </svg>
        <div>
          <strong>{value}</strong><span>{suffix}</span>
        </div>
      </div>
      <div>
        <p className="insight-metric-label">{label}</p>
        <strong className="insight-gauge-detail">{detail}</strong>
      </div>
    </article>
  );
}

function PanelHeading({ eyebrow, title, meta }: { eyebrow: string; title: string; meta?: string }) {
  return (
    <header className="insight-panel-heading">
      <div>
        <p>{eyebrow}</p>
        <h3>{title}</h3>
      </div>
      {meta ? <span>{meta}</span> : null}
    </header>
  );
}

function ReasoningTrace({
  steps,
  onEvidenceSelect,
  onCopy
}: {
  steps: EvidenceChainStep[];
  onEvidenceSelect?: (evidenceId: string) => void;
  onCopy: () => void;
}) {
  return (
    <section className="insight-panel">
      <PanelHeading eyebrow="Auditable, high level" title="Evidence chain" meta={`${steps.length} steps`} />
      <div className="insight-privacy-note">
        This is an operational trace of evidence and system outputs - not hidden model reasoning.
      </div>
      <ol className="insight-chain">
        {steps.length ? steps.map((step) => (
          <li key={`${step.step}-${step.title}`}>
            <span className="insight-chain-marker">{step.step}</span>
            <div>
              <div className="insight-chain-title">
                <h4>{step.title}</h4>
                <span>{step.agent_name}</span>
              </div>
              <p>{step.description}</p>
              <EvidenceReferences ids={step.evidence_ids} onSelect={onEvidenceSelect} />
            </div>
          </li>
        )) : <li className="insight-chain-empty">Run detection to build the evidence chain.</li>}
      </ol>
      {steps.length ? (
        <button type="button" className="insight-text-button" onClick={onCopy}>
          <Clipboard size={14} aria-hidden="true" /> Copy evidence chain
        </button>
      ) : null}
    </section>
  );
}

function ConsensusPanel({ consensus }: { consensus: AgentConsensus }) {
  const agents = consensus.agents;
  const [verdictFilter, setVerdictFilter] = useState<"all" | AgentConsensusMember["verdict"]>("all");
  const filtered = verdictFilter === "all" ? agents : agents.filter((agent) => agent.verdict === verdictFilter);

  return (
    <section className="insight-panel">
      <div className="insight-panel-heading insight-panel-heading-controls">
        <div>
          <p>Deterministic analysis modules</p>
          <h3>Agent consensus</h3>
        </div>
        <label className="insight-filter-label compact">
          <span>Verdict</span>
          <select
            value={verdictFilter}
            onChange={(event) => setVerdictFilter(event.target.value as typeof verdictFilter)}
          >
            <option value="all">All ({agents.length})</option>
            <option value="agree">Supports</option>
            <option value="review">Review</option>
            <option value="insufficient_data">Insufficient</option>
          </select>
        </label>
      </div>
      <div className="insight-privacy-note">
        Proposition: {consensus.proposition}
      </div>
      <div className="insight-agent-list">
        {filtered.length ? filtered.map((agent) => (
          <article key={agent.agent_name} className={`insight-agent is-${agent.verdict}`}>
            <div className="insight-agent-heading">
              <strong>{agent.agent_name}</strong>
              <span>{verdictLabels[agent.verdict]}</span>
            </div>
            <p>{agent.rationale}</p>
            <footer>
              <span>Confidence {clampScore(agent.confidence)}%</span>
              <span>{agent.evidence_ids.length} evidence refs</span>
            </footer>
          </article>
        )) : <EmptyState text="No agents match this filter." />}
      </div>
    </section>
  );
}

function EvidenceReferences({
  ids,
  onSelect
}: {
  ids: string[];
  onSelect?: (evidenceId: string) => void;
}) {
  if (!ids.length) return <span className="insight-no-evidence">No direct evidence reference</span>;
  return (
    <span className="insight-evidence-references" aria-label={`${ids.length} evidence references`}>
      {ids.slice(0, 4).map((id) => onSelect ? (
        <button type="button" key={id} onClick={() => onSelect(id)} title={id}>
          EV-{id.slice(0, 6)}
        </button>
      ) : <span key={id} title={id}>EV-{id.slice(0, 6)}</span>)}
      {ids.length > 4 ? <span>+{ids.length - 4}</span> : null}
    </span>
  );
}

function AttackTimeline({
  events,
  onEvidenceSelect
}: {
  events: TimelineEvent[];
  onEvidenceSelect?: (evidenceId: string) => void;
}) {
  if (!events.length) return <EmptyState text="No timeline events match this filter." />;
  return (
    <ol className="insight-timeline">
      {events.map((event, index) => (
        <li key={`${event.event_type}-${event.occurred_at}-${event.title}-${index}`}>
          <span className="insight-timeline-dot" aria-hidden="true" />
          <time dateTime={event.occurred_at}>{formatTimestamp(event.occurred_at)}</time>
          <div className="insight-timeline-title">
            <h4>{event.title}</h4>
            <span>{event.event_type}</span>
          </div>
          <p>{event.detail}</p>
          <EvidenceReferences ids={event.evidence_ids} onSelect={onEvidenceSelect} />
        </li>
      ))}
    </ol>
  );
}

interface NodePosition {
  x: number;
  y: number;
}

function calculateGraphLayout(nodes: GraphNode[], relationships: GraphRelationship[]): Map<string, NodePosition> {
  const positions = new Map<string, NodePosition>();
  if (!nodes.length) return positions;

  const degree = new Map(nodes.map((node) => [node.id, 0]));
  for (const edge of relationships) {
    degree.set(edge.source, (degree.get(edge.source) ?? 0) + 1);
    degree.set(edge.target, (degree.get(edge.target) ?? 0) + 1);
  }
  const ordered = [...nodes].sort((left, right) => {
    const leftCase = left.type.toLowerCase() === "case" ? 1 : 0;
    const rightCase = right.type.toLowerCase() === "case" ? 1 : 0;
    return rightCase - leftCase || (degree.get(right.id) ?? 0) - (degree.get(left.id) ?? 0) || left.id.localeCompare(right.id);
  });

  if (ordered.length > 36) {
    const columns = Math.ceil(Math.sqrt(ordered.length * 1.8));
    const rows = Math.ceil(ordered.length / columns);
    const xStep = 760 / Math.max(columns - 1, 1);
    const yStep = 340 / Math.max(rows - 1, 1);
    ordered.forEach((node, index) => {
      positions.set(node.id, {
        x: 50 + (index % columns) * xStep,
        y: 45 + Math.floor(index / columns) * yStep
      });
    });
    return positions;
  }
  positions.set(ordered[0].id, { x: 430, y: 215 });

  const remaining = ordered.slice(1);
  let offset = 0;
  let ring = 0;
  while (offset < remaining.length) {
    const count = Math.min(10 + ring * 4, remaining.length - offset);
    const radiusX = Math.min(360, 150 + ring * 100);
    const radiusY = Math.min(185, 105 + ring * 64);
    for (let index = 0; index < count; index += 1) {
      const angle = -Math.PI / 2 + (index / count) * Math.PI * 2;
      positions.set(remaining[offset + index].id, {
        x: 430 + Math.cos(angle) * radiusX,
        y: 215 + Math.sin(angle) * radiusY
      });
    }
    offset += count;
    ring += 1;
  }
  return positions;
}

function KnowledgeGraph({ graph }: { graph: CaseInsights["knowledge_graph"] }) {
  const [searchQuery, setSearchQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const nodeTypes = useMemo(() => Array.from(new Set(graph.nodes.map((node) => node.type))).sort(), [graph.nodes]);
  const typeColors = useMemo(
    () => new Map(nodeTypes.map((type, index) => [type, graphPalette[index % graphPalette.length]])),
    [nodeTypes]
  );

  const visibleGraph = useMemo(() => {
    const normalized = searchQuery.trim().toLowerCase();
    const base = graph.nodes.filter((node) =>
      (typeFilter === "all" || node.type === typeFilter) &&
      (!normalized || `${node.label} ${node.id} ${node.type}`.toLowerCase().includes(normalized))
    );
    const directIds = new Set(base.map((node) => node.id));
    const visibleIds = new Set(directIds);
    if (normalized || typeFilter !== "all") {
      for (const edge of graph.relationships) {
        if (directIds.has(edge.source)) visibleIds.add(edge.target);
        if (directIds.has(edge.target)) visibleIds.add(edge.source);
      }
    }
    const nodes = graph.nodes.filter((node) => visibleIds.has(node.id));
    const relationships = graph.relationships.filter(
      (edge) => visibleIds.has(edge.source) && visibleIds.has(edge.target)
    );
    return { nodes, relationships };
  }, [graph.nodes, graph.relationships, searchQuery, typeFilter]);

  const positions = useMemo(
    () => calculateGraphLayout(visibleGraph.nodes, visibleGraph.relationships),
    [visibleGraph.nodes, visibleGraph.relationships]
  );
  const selectedNode = visibleGraph.nodes.find((node) => node.id === selectedNodeId) ?? null;
  const effectiveSelectedNodeId = selectedNode?.id ?? null;
  const selectedRelationships = selectedNode
    ? visibleGraph.relationships.filter((edge) => edge.source === selectedNode.id || edge.target === selectedNode.id)
    : [];
  const connectedNodeIds = new Set(selectedRelationships.flatMap((edge) => [edge.source, edge.target]));

  function selectNode(nodeId: string) {
    setSelectedNodeId((current) => current === nodeId ? null : nodeId);
  }

  return (
    <section className="insight-panel insight-graph-panel">
      <div className="insight-panel-heading insight-panel-heading-controls">
        <div>
          <p>Indicators, evidence, observations, and alerts</p>
          <h3>Knowledge graph</h3>
        </div>
        <div className="insight-graph-filters">
          <label>
            <Search size={14} aria-hidden="true" />
            <span className="sr-only">Search graph nodes</span>
            <input
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              placeholder="Find node"
            />
          </label>
          <label>
            <span className="sr-only">Filter graph node type</span>
            <select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)}>
              <option value="all">All node types</option>
              {nodeTypes.map((type) => <option key={type} value={type}>{type}</option>)}
            </select>
          </label>
        </div>
      </div>

      <div className="insight-graph-legend" aria-label="Knowledge graph legend">
        {nodeTypes.map((type) => (
          <span key={type}><i style={{ backgroundColor: typeColors.get(type) }} />{type}</span>
        ))}
      </div>
      {graph.truncated ? (
        <p className="insight-privacy-note" role="status">
          Showing the highest-connectivity {graph.nodes.length} of {graph.total_nodes ?? graph.nodes.length} nodes
          and {graph.relationships.length} of {graph.total_relationships ?? graph.relationships.length} relationships.
          Use the filters to focus the bounded operational view.
        </p>
      ) : null}

      <div className="insight-graph-layout">
        <div className="insight-graph-canvas">
          {visibleGraph.nodes.length ? (
            <svg viewBox="0 0 860 430" role="group" aria-label={`Interactive knowledge graph with ${visibleGraph.nodes.length} nodes and ${visibleGraph.relationships.length} relationships`}>
              <defs>
                <marker id="insight-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 0 L 10 5 L 0 10 z" />
                </marker>
              </defs>
              <g className="insight-graph-edges">
                {visibleGraph.relationships.map((edge) => {
                  const source = positions.get(edge.source);
                  const target = positions.get(edge.target);
                  if (!source || !target) return null;
                  const isConnected = !effectiveSelectedNodeId || edge.source === effectiveSelectedNodeId || edge.target === effectiveSelectedNodeId;
                  return (
                    <g key={edge.id} className={isConnected ? "is-connected" : "is-muted"}>
                      <line x1={source.x} y1={source.y} x2={target.x} y2={target.y} markerEnd="url(#insight-arrow)" />
                      {(effectiveSelectedNodeId || visibleGraph.relationships.length <= 12) ? (
                        <text x={(source.x + target.x) / 2} y={(source.y + target.y) / 2 - 5}>{edge.type}</text>
                      ) : null}
                    </g>
                  );
                })}
              </g>
              <g className="insight-graph-nodes">
                {visibleGraph.nodes.map((node) => {
                  const position = positions.get(node.id);
                  if (!position) return null;
                  const selected = node.id === effectiveSelectedNodeId;
                  const muted = Boolean(effectiveSelectedNodeId && !selected && !connectedNodeIds.has(node.id));
                  return (
                    <g
                      key={node.id}
                      role="button"
                      tabIndex={0}
                      aria-label={`${node.type}: ${node.label}`}
                      aria-pressed={selected}
                      className={`${selected ? "is-selected" : ""} ${muted ? "is-muted" : ""}`}
                      transform={`translate(${position.x} ${position.y})`}
                      onClick={() => selectNode(node.id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          selectNode(node.id);
                        }
                      }}
                    >
                      <title>{node.label} ({node.type})</title>
                      <circle r={selected ? 24 : 19} style={{ fill: typeColors.get(node.type) }} />
                      <text y={34}>{node.label.length > 24 ? `${node.label.slice(0, 21)}...` : node.label}</text>
                    </g>
                  );
                })}
              </g>
            </svg>
          ) : <EmptyState text="No graph nodes match the current filters." />}
        </div>

        <aside className="insight-graph-inspector" aria-live="polite">
          {selectedNode ? (
            <>
              <div className="insight-inspector-heading">
                <span style={{ backgroundColor: typeColors.get(selectedNode.type) }} />
                <div><small>{selectedNode.type}</small><h4>{selectedNode.label}</h4></div>
              </div>
              <code>{selectedNode.id}</code>
              <dl>
                {Object.entries(selectedNode.properties).slice(0, 8).map(([key, value]) => (
                  <div key={key}><dt>{key}</dt><dd>{String(value)}</dd></div>
                ))}
              </dl>
              <h5>{selectedRelationships.length} connected relationships</h5>
              <ul>
                {selectedRelationships.slice(0, 8).map((edge) => (
                  <li key={edge.id}>
                    <strong>{edge.type}</strong>
                    <span>{edge.source === selectedNode.id ? "to" : "from"} {(edge.source === selectedNode.id ? edge.target : edge.source).slice(0, 16)}</span>
                  </li>
                ))}
              </ul>
              <button type="button" className="insight-text-button" onClick={() => setSelectedNodeId(null)}>Clear selection</button>
            </>
          ) : (
            <div className="insight-inspector-empty">
              <strong>Select a node</strong>
              <p>Connected edges will be highlighted and the node's source properties will appear here.</p>
              <span>{visibleGraph.nodes.length} nodes | {visibleGraph.relationships.length} relationships</span>
            </div>
          )}
        </aside>
      </div>
    </section>
  );
}

function EmptyState({ text }: { text: string }) {
  return <p className="insight-empty-state">{text}</p>;
}
