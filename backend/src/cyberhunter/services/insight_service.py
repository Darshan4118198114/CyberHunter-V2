from collections import defaultdict
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import EvidenceStatus
from cyberhunter.infrastructure.models import (
    Case,
    Evidence,
    Investigation,
    MitreTechnique,
    Observation,
    ObservationMitreMapping,
)
from cyberhunter.schemas.detection import EvidenceCorrelationRead, RiskScoreRead, TimelineEvent
from cyberhunter.schemas.graph import GraphNode, GraphRelationship, GraphResult
from cyberhunter.schemas.insights import (
    AgentAssessmentRead,
    AgentConsensusRead,
    CaseInsightsRead,
    ConfidenceFactorRead,
    EvidenceChainStepRead,
    EvidenceProvenanceRead,
    InsightMethodologyRead,
    MitreTechniqueFindingRead,
)
from cyberhunter.services.detection_service import DetectionService
from cyberhunter.services.graph_service import GraphService

INDICATOR_NODE_TYPES = {"IP", "Domain", "File", "Registry", "Process", "Host", "User"}
MAX_INSIGHT_GRAPH_NODES = 80
MAX_INSIGHT_GRAPH_RELATIONSHIPS = 240


class InsightService:
    """Build a read-only, evidence-backed investigation snapshot for a case."""

    METHODOLOGY_VERSION = "case-insights-v1"

    def __init__(self, db: Session):
        self.db = db

    def build_case_insights(self, case_id: UUID) -> CaseInsightsRead:
        case = self.db.get(Case, case_id)
        if case is None:
            raise DomainError(
                "Case not found",
                "The requested investigation insight scope does not exist.",
                404,
            )

        evidence = list(
            self.db.scalars(
                select(Evidence)
                .where(
                    Evidence.case_id == case_id,
                    Evidence.status == EvidenceStatus.active,
                )
                .order_by(Evidence.created_at)
            )
        )
        active_evidence_ids = {item.id for item in evidence}
        observations = [
            item
            for item in self.db.scalars(
                select(Observation)
                .where(Observation.case_id == case_id)
                .order_by(Observation.observed_at)
            )
            if item.evidence_id is None or item.evidence_id in active_evidence_ids
        ]
        investigations = list(
            self.db.scalars(
                select(Investigation)
                .where(Investigation.case_id == case_id)
                .order_by(Investigation.created_at)
            )
        )

        detection = DetectionService(self.db)
        threat = detection.score_case(case_id)
        correlations = detection.correlate_evidence(case_id)
        timeline = self._active_timeline(
            detection.build_timeline(case_id),
            active_evidence_ids,
        )
        provenance = self._provenance(evidence)
        techniques = self._mitre_findings(case_id, active_evidence_ids)
        confidence_score, confidence_factors = self._confidence(
            evidence,
            observations,
        )
        knowledge_graph = self._knowledge_graph(
            case_id,
            evidence,
            observations,
            techniques,
        )
        consensus = self._consensus(
            case=case,
            evidence=evidence,
            observations=observations,
            investigations=investigations,
            correlations=correlations,
            threat=threat,
            techniques=techniques,
            timeline=timeline,
            graph=knowledge_graph,
        )
        reasoning_trace = self._evidence_chain(
            evidence=evidence,
            observations=observations,
            correlations=correlations,
            threat=threat,
            techniques=techniques,
            graph=knowledge_graph,
        )
        generated_at = datetime.now(UTC)

        return CaseInsightsRead(
            case_id=case_id,
            generated_at=generated_at,
            confidence_score=confidence_score,
            confidence_label=self._confidence_label(confidence_score, bool(evidence)),
            confidence_factors=confidence_factors,
            threat_score=threat.risk_score,
            threat_level=threat.risk_level,
            threat_factors=threat.factors,
            agent_consensus=consensus,
            mitre_techniques=techniques,
            timeline=timeline,
            evidence_provenance=provenance,
            reasoning_trace=reasoning_trace,
            knowledge_graph=knowledge_graph,
            methodology=InsightMethodologyRead(
                version=self.METHODOLOGY_VERSION,
                description=(
                    "Confidence combines persisted evidence reliability, distinct source-label "
                    "coverage, observation coverage, and attributable producer/event time. "
                    "Threat score reuses the case detection risk engine. Consensus records how "
                    "ten deterministic analysis modules vote on one published proposition; it "
                    "is not hidden model reasoning or a vote by human analysts."
                ),
                data_freshness=self._data_freshness(
                    case,
                    evidence,
                    observations,
                    investigations,
                ),
            ),
        )

    def _confidence(
        self,
        evidence: list[Evidence],
        observations: list[Observation],
    ) -> tuple[int, list[ConfidenceFactorRead]]:
        evidence_ids = [item.id for item in evidence]
        if evidence:
            average_confidence = sum(item.confidence for item in evidence) / len(evidence)
            # Integer half-up rounding keeps the published 70-point weighting stable
            # across Python/platform floating-point implementations.
            reliability = (
                sum(item.confidence for item in evidence) * 70 + len(evidence) * 50
            ) // (len(evidence) * 100)
            source_count = len({item.source.strip().lower() for item in evidence})
            diversity = round(min(max(source_count - 1, 0), 2) / 2 * 10)
            observed_ids = {
                item.evidence_id
                for item in observations
                if item.evidence_id is not None
            }
            coverage = round(len(observed_ids.intersection(evidence_ids)) / len(evidence) * 10)
            attributed_ids = [
                item.id
                for item in evidence
                if item.producer_attribution != "unknown" and item.observed_at is not None
            ]
            attribution = round(len(attributed_ids) / len(evidence) * 10)
        else:
            average_confidence = 0.0
            source_count = 0
            reliability = diversity = coverage = attribution = 0
            observed_ids = set()
            attributed_ids = []

        factors = [
            ConfidenceFactorRead(
                label="Evidence reliability",
                contribution=reliability,
                detail=(
                    f"70-point weighted contribution from a {average_confidence:.1f}% "
                    f"mean confidence across {len(evidence)} active evidence objects."
                ),
                evidence_ids=evidence_ids,
            ),
            ConfidenceFactorRead(
                label="Distinct source-label coverage",
                contribution=diversity,
                detail=(
                    f"10-point contribution from {source_count} distinct persisted "
                    "source labels. Labels are not assumed to prove collector independence."
                ),
                evidence_ids=evidence_ids,
            ),
            ConfidenceFactorRead(
                label="Observation coverage",
                contribution=coverage,
                detail=(
                    f"10-point contribution from {len(observed_ids)} evidence objects "
                    "linked to detection or analyst observations."
                ),
                evidence_ids=self._unique_uuids(observed_ids),
            ),
            ConfidenceFactorRead(
                label="Producer and event-time attribution",
                contribution=attribution,
                detail=(
                    f"10-point contribution from {len(attributed_ids)} evidence objects with "
                    "a persisted or source-inferred producer and an explicit observed time."
                ),
                evidence_ids=attributed_ids,
            ),
        ]
        return min(sum(item.contribution for item in factors), 100), factors

    def _mitre_findings(
        self,
        case_id: UUID,
        active_evidence_ids: set[UUID],
    ) -> list[MitreTechniqueFindingRead]:
        evidence_scope = (
            or_(
                Observation.evidence_id.is_(None),
                Observation.evidence_id.in_(active_evidence_ids),
            )
            if active_evidence_ids
            else Observation.evidence_id.is_(None)
        )
        rows = self.db.execute(
            select(ObservationMitreMapping, MitreTechnique, Observation)
            .join(
                Observation,
                Observation.id == ObservationMitreMapping.observation_id,
            )
            .join(
                MitreTechnique,
                MitreTechnique.id == ObservationMitreMapping.technique_id,
            )
            .where(Observation.case_id == case_id, evidence_scope)
            .order_by(MitreTechnique.tactic, MitreTechnique.technique_id)
        ).all()
        grouped: dict[
            UUID,
            list[tuple[ObservationMitreMapping, MitreTechnique, Observation]],
        ] = defaultdict(list)
        for mapping, technique, observation in rows:
            grouped[technique.id].append((mapping, technique, observation))

        findings: list[MitreTechniqueFindingRead] = []
        for group_rows in grouped.values():
            technique = group_rows[0][1]
            mappings = [item[0] for item in group_rows]
            observations = [item[2] for item in group_rows]
            findings.append(
                MitreTechniqueFindingRead(
                    technique_id=technique.technique_id,
                    name=technique.name,
                    tactic=technique.tactic,
                    description=technique.description,
                    evidence_ids=self._unique_uuids(
                        item.evidence_id
                        for item in observations
                        if item.evidence_id is not None
                    ),
                    observation_ids=self._unique_uuids(item.id for item in observations),
                    confidence=round(sum(item.confidence for item in mappings) / len(mappings)),
                    rationale=" ".join(dict.fromkeys(item.rationale for item in mappings)),
                )
            )
        return findings

    def _provenance(self, evidence: list[Evidence]) -> list[EvidenceProvenanceRead]:
        return [
            EvidenceProvenanceRead(
                evidence_id=item.id,
                producer_agent=item.producer_agent,
                producer_attribution=item.producer_attribution,
                source=item.source,
                summary=item.summary,
                confidence=item.confidence,
                observed_at=item.observed_at,
                created_at=item.created_at,
                created_by_id=item.created_by_id,
            )
            for item in evidence
        ]

    def _knowledge_graph(
        self,
        case_id: UUID,
        evidence: list[Evidence],
        observations: list[Observation],
        techniques: list[MitreTechniqueFindingRead],
    ) -> GraphResult:
        # Use the database-backed graph for a complete snapshot even when Neo4j has
        # not been synchronized yet. The existing graph service behavior is unchanged.
        base_graph = GraphService(self.db, None).case_graph(case_id)
        nodes = {item.id: item for item in base_graph.nodes}
        relationships = {item.id: item for item in base_graph.relationships}
        indicator_targets_by_evidence: dict[str, list[str]] = defaultdict(list)
        for relationship in base_graph.relationships:
            target = nodes.get(relationship.target)
            if target is not None and target.type in INDICATOR_NODE_TYPES:
                indicator_targets_by_evidence[relationship.source].append(relationship.target)

        for observation in observations:
            node_id = f"observation:{observation.id}"
            is_alert = observation.source.lower() in {"rule", "behavior", "detection"}
            nodes[node_id] = GraphNode(
                id=node_id,
                label=observation.value,
                type="Alert" if is_alert else "Observation",
                properties={
                    "source": observation.source,
                    "observed_at": observation.observed_at.isoformat(),
                    "evidence_id": (
                        str(observation.evidence_id) if observation.evidence_id else None
                    ),
                    "rule_id": observation.observation_metadata.get("rule_id"),
                },
            )
            evidence_target_id = (
                str(observation.evidence_id) if observation.evidence_id is not None else None
            )
            evidence_target_exists = evidence_target_id in nodes if evidence_target_id else False
            target_id = evidence_target_id if evidence_target_exists else str(case_id)
            relationship_type = "EVIDENCED_BY" if evidence_target_exists else "BELONGS_TO"
            relationship_id = f"{node_id}:{relationship_type}:{target_id}"
            relationships[relationship_id] = GraphRelationship(
                id=relationship_id,
                source=node_id,
                target=target_id,
                type=relationship_type,
                properties={"observation_id": str(observation.id)},
            )
            if observation.evidence_id is not None:
                for indicator_id in indicator_targets_by_evidence[str(observation.evidence_id)]:
                    indicator_relationship_id = f"{node_id}:RELATED_INDICATOR:{indicator_id}"
                    relationships[indicator_relationship_id] = GraphRelationship(
                        id=indicator_relationship_id,
                        source=node_id,
                        target=indicator_id,
                        type="RELATED_INDICATOR",
                        properties={"evidence_id": str(observation.evidence_id)},
                    )

        for technique in techniques:
            technique_node_id = f"mitre:{technique.technique_id}"
            nodes[technique_node_id] = GraphNode(
                id=technique_node_id,
                label=f"{technique.technique_id} - {technique.name}",
                type="MITRE Technique",
                properties={
                    "technique_id": technique.technique_id,
                    "name": technique.name,
                    "tactic": technique.tactic,
                    "confidence": technique.confidence,
                },
            )
            for observation_id in technique.observation_ids:
                source_id = f"observation:{observation_id}"
                relationship_id = f"{source_id}:MAPS_TO:{technique_node_id}"
                relationships[relationship_id] = GraphRelationship(
                    id=relationship_id,
                    source=source_id,
                    target=technique_node_id,
                    type="MAPS_TO",
                    properties={"confidence": technique.confidence},
                )

        # Keep evidence source attribution available to graph inspectors.
        evidence_by_id = {str(item.id): item for item in evidence}
        for node_id, item in list(nodes.items()):
            evidence_item = evidence_by_id.get(node_id)
            if evidence_item is not None:
                nodes[node_id] = GraphNode(
                    id=item.id,
                    label=item.label,
                    type=item.type,
                    properties={
                        **item.properties,
                        "source": evidence_item.source,
                        "producer_agent": evidence_item.producer_agent,
                    },
                )
        return self._bounded_graph(
            GraphResult(
                nodes=list(nodes.values()),
                relationships=list(relationships.values()),
            )
        )

    def _consensus(
        self,
        *,
        case: Case,
        evidence: list[Evidence],
        observations: list[Observation],
        investigations: list[Investigation],
        correlations: list[EvidenceCorrelationRead],
        threat: RiskScoreRead,
        techniques: list[MitreTechniqueFindingRead],
        timeline: list[TimelineEvent],
        graph: GraphResult,
    ) -> AgentConsensusRead:
        evidence_ids = [item.id for item in evidence]
        average_confidence = (
            round(sum(item.confidence for item in evidence) / len(evidence)) if evidence else 0
        )
        correlation_ids = self._unique_uuids(
            evidence_id
            for correlation in correlations
            for evidence_id in correlation.evidence_ids
        )
        technique_ids = self._unique_uuids(
            evidence_id for technique in techniques for evidence_id in technique.evidence_ids
        )
        observation_evidence_ids = self._unique_uuids(
            item.evidence_id for item in observations if item.evidence_id is not None
        )
        source_count = len({item.source.strip().lower() for item in evidence})
        graph_types = {node.type for node in graph.nodes}
        nodes_by_id = {node.id: node for node in graph.nodes}
        has_alert_indicator_path = any(
            relationship.type == "RELATED_INDICATOR"
            and nodes_by_id.get(relationship.source) is not None
            and nodes_by_id[relationship.source].type == "Alert"
            and nodes_by_id.get(relationship.target) is not None
            and nodes_by_id[relationship.target].type in INDICATOR_NODE_TYPES
            for relationship in graph.relationships
        )
        provenance_complete = bool(evidence) and all(
            item.producer_attribution != "unknown" and item.observed_at is not None
            for item in evidence
        )
        event_types = {item.event_type for item in timeline}
        supports_claim = threat.risk_score >= 30

        agents = [
            self._assessment(
                "Evidence Quality Agent",
                "agree" if supports_claim and evidence and average_confidence >= 70 else (
                    "review" if evidence else "insufficient_data"
                ),
                average_confidence,
                (
                    f"{len(evidence)} active evidence objects have a mean persisted "
                    f"confidence of {average_confidence}%."
                ),
                evidence_ids,
            ),
            self._assessment(
                "Behavior Detection Agent",
                "agree" if supports_claim and observations else (
                    "review" if evidence else "insufficient_data"
                ),
                min(100, 50 + len(observations) * 10) if observations else average_confidence,
                f"{len(observations)} detection or analyst observations support the case.",
                observation_evidence_ids,
            ),
            self._assessment(
                "Correlation Agent",
                "agree" if supports_claim and correlations else (
                    "review" if len(evidence) > 1 else "insufficient_data"
                ),
                min(100, 60 + len(correlations) * 10) if correlations else 35,
                f"{len(correlations)} shared-observable correlations were identified.",
                correlation_ids,
            ),
            self._assessment(
                "Threat Scoring Agent",
                "agree" if threat.risk_score >= 30 else (
                    "review" if evidence else "insufficient_data"
                ),
                threat.risk_score,
                (
                    f"The deterministic detection engine rates the case "
                    f"{threat.risk_level.value} at {threat.risk_score}/100."
                ),
                threat.supporting_evidence_ids,
            ),
            self._assessment(
                "MITRE Mapping Agent",
                "agree" if supports_claim and techniques else (
                    "review" if observations else "insufficient_data"
                ),
                max((item.confidence for item in techniques), default=0),
                f"{len(techniques)} named ATT&CK techniques are mapped to observations.",
                technique_ids,
            ),
            self._assessment(
                "Timeline Reconstruction Agent",
                "agree" if supports_claim and len(event_types) >= 2 else (
                    "review" if timeline else "insufficient_data"
                ),
                min(100, 50 + len(event_types) * 15) if timeline else 0,
                (
                    f"{len(timeline)} events across {len(event_types)} artifact types form "
                    "the attack timeline."
                ),
                self._unique_uuids(
                    evidence_id for event in timeline for evidence_id in event.evidence_ids
                ),
            ),
            self._assessment(
                "Provenance Agent",
                "agree" if supports_claim and provenance_complete else (
                    "review" if evidence else "insufficient_data"
                ),
                100 if provenance_complete else (50 if evidence else 0),
                (
                    "Every active evidence object has producer attribution and an explicit "
                    "observed timestamp."
                    if provenance_complete
                    else "One or more evidence provenance fields require review."
                ),
                evidence_ids,
            ),
            self._assessment(
                "Relationship Graph Agent",
                "agree" if supports_claim and has_alert_indicator_path else (
                    "review" if graph.relationships else "insufficient_data"
                ),
                90 if has_alert_indicator_path else (45 if graph.relationships else 0),
                (
                    "The graph connects alert observations to supporting evidence and "
                    "indicator nodes."
                    if has_alert_indicator_path
                    else "The graph exists but lacks a complete alert-to-indicator path."
                ),
                observation_evidence_ids,
            ),
            self._assessment(
                "Indicator Intelligence Agent",
                "agree" if supports_claim and has_alert_indicator_path else (
                    "review" if evidence else "insufficient_data"
                ),
                80 if has_alert_indicator_path else 30,
                (
                    f"{len(graph_types.intersection(INDICATOR_NODE_TYPES))} indicator or "
                    "entity classes are represented in the knowledge graph."
                ),
                evidence_ids,
            ),
            self._assessment(
                "Case Context Agent",
                "agree" if supports_claim and investigations else (
                    "review" if evidence else "insufficient_data"
                ),
                min(100, 60 + len(investigations) * 10) if investigations else 35,
                (
                    f"{len(investigations)} investigations contextualize a "
                    f"{case.severity.value}-severity case across {source_count} sources."
                ),
                evidence_ids,
            ),
        ]
        agreeing_agents = sum(item.verdict == "agree" for item in agents)
        return AgentConsensusRead(
            proposition=(
                "The active evidence supports the reported malicious-activity threat assessment."
            ),
            agreeing_agents=agreeing_agents,
            total_agents=len(agents),
            percentage=round(agreeing_agents / len(agents) * 100),
            agents=agents,
        )

    def _evidence_chain(
        self,
        *,
        evidence: list[Evidence],
        observations: list[Observation],
        correlations: list[EvidenceCorrelationRead],
        threat: RiskScoreRead,
        techniques: list[MitreTechniqueFindingRead],
        graph: GraphResult,
    ) -> list[EvidenceChainStepRead]:
        evidence_ids = [item.id for item in evidence]
        observation_ids = [item.id for item in observations]
        correlated_ids = self._unique_uuids(
            evidence_id
            for correlation in correlations
            for evidence_id in correlation.evidence_ids
        )
        technique_names = ", ".join(
            f"{item.technique_id} {item.name}" for item in techniques
        ) or "no persisted mapping"
        return [
            EvidenceChainStepRead(
                step=1,
                title="Acquire and normalize evidence",
                description=(
                    f"Loaded {len(evidence)} active, versioned evidence objects from "
                    "the selected case."
                ),
                agent_name="Evidence Ingestion Agent",
                evidence_ids=evidence_ids,
            ),
            EvidenceChainStepRead(
                step=2,
                title="Verify provenance",
                description=(
                    "Checked persisted producer/source, creator, confidence, and timestamp "
                    "fields before using evidence downstream."
                ),
                agent_name="Provenance Agent",
                evidence_ids=evidence_ids,
            ),
            EvidenceChainStepRead(
                step=3,
                title="Extract suspicious behavior",
                description=(
                    f"Linked {len(observations)} rule, behavior, or analyst observations "
                    "to their supporting evidence."
                ),
                agent_name="Behavior Detection Agent",
                evidence_ids=self._unique_uuids(
                    item.evidence_id for item in observations if item.evidence_id is not None
                ),
                observation_ids=observation_ids,
            ),
            EvidenceChainStepRead(
                step=4,
                title="Correlate shared indicators",
                description=(
                    f"Found {len(correlations)} cross-evidence links using normalized "
                    "observable values."
                ),
                agent_name="Correlation Agent",
                evidence_ids=correlated_ids,
                observation_ids=observation_ids,
            ),
            EvidenceChainStepRead(
                step=5,
                title="Aggregate threat score",
                description=(
                    f"Applied published rule weights and corroboration bonuses to produce "
                    f"{threat.risk_score}/100 ({threat.risk_level.value})."
                ),
                agent_name="Threat Scoring Agent",
                evidence_ids=threat.supporting_evidence_ids,
                observation_ids=observation_ids,
            ),
            EvidenceChainStepRead(
                step=6,
                title="Map behavior to MITRE ATT&CK",
                description=f"Resolved persisted observation mappings to {technique_names}.",
                agent_name="MITRE Mapping Agent",
                evidence_ids=self._unique_uuids(
                    evidence_id
                    for technique in techniques
                    for evidence_id in technique.evidence_ids
                ),
                observation_ids=self._unique_uuids(
                    observation_id
                    for technique in techniques
                    for observation_id in technique.observation_ids
                ),
            ),
            EvidenceChainStepRead(
                step=7,
                title="Assemble relationship graph",
                description=(
                    f"Connected {len(graph.nodes)} case, alert, evidence, indicator, and "
                    f"technique nodes with {len(graph.relationships)} sourced relationships."
                ),
                agent_name="Relationship Graph Agent",
                evidence_ids=evidence_ids,
                observation_ids=observation_ids,
            ),
        ]

    @staticmethod
    def _assessment(
        agent_name: str,
        verdict: str,
        confidence: int,
        rationale: str,
        evidence_ids: list[UUID],
    ) -> AgentAssessmentRead:
        return AgentAssessmentRead(
            agent_name=agent_name,
            verdict=verdict,
            confidence=max(0, min(round(confidence), 100)),
            rationale=rationale,
            evidence_ids=evidence_ids,
        )

    @staticmethod
    def _confidence_label(score: int, has_evidence: bool) -> str:
        if not has_evidence:
            return "Insufficient data"
        if score >= 85:
            return "Very high"
        if score >= 70:
            return "High"
        if score >= 50:
            return "Moderate"
        return "Low"

    @staticmethod
    def _data_freshness(
        case: Case,
        evidence: list[Evidence],
        observations: list[Observation],
        investigations: list[Investigation],
    ) -> datetime | None:
        timestamps = [case.updated_at]
        timestamps.extend(item.created_at for item in evidence)
        timestamps.extend(item.created_at for item in observations)
        timestamps.extend(item.updated_at for item in investigations)
        normalized = [InsightService._as_utc(value) for value in timestamps if value is not None]
        return max(normalized) if normalized else None

    @staticmethod
    def _as_utc(value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @staticmethod
    def _unique_uuids(values) -> list[UUID]:
        return list(dict.fromkeys(value for value in values if value is not None))

    @staticmethod
    def _active_timeline(
        raw_events: list[dict],
        active_evidence_ids: set[UUID],
    ) -> list[TimelineEvent]:
        events: list[TimelineEvent] = []
        for raw_event in raw_events:
            event = TimelineEvent.model_validate(raw_event)
            if not event.evidence_ids:
                events.append(event)
                continue
            supporting_ids = [
                evidence_id
                for evidence_id in event.evidence_ids
                if evidence_id in active_evidence_ids
            ]
            if supporting_ids:
                events.append(event.model_copy(update={"evidence_ids": supporting_ids}))
        return events

    @staticmethod
    def _bounded_graph(graph: GraphResult) -> GraphResult:
        total_nodes = len(graph.nodes)
        total_relationships = len(graph.relationships)
        if (
            total_nodes <= MAX_INSIGHT_GRAPH_NODES
            and total_relationships <= MAX_INSIGHT_GRAPH_RELATIONSHIPS
        ):
            return graph.model_copy(
                update={
                    "total_nodes": total_nodes,
                    "total_relationships": total_relationships,
                }
            )

        degree = {node.id: 0 for node in graph.nodes}
        for relationship in graph.relationships:
            degree[relationship.source] = degree.get(relationship.source, 0) + 1
            degree[relationship.target] = degree.get(relationship.target, 0) + 1
        type_priority = {
            "Case": 0,
            "Alert": 1,
            "Evidence": 2,
            "MITRE Technique": 4,
            "Observation": 5,
            "Investigation": 6,
        }
        ordered_nodes = sorted(
            graph.nodes,
            key=lambda node: (
                type_priority.get(node.type, 3 if node.type in INDICATOR_NODE_TYPES else 7),
                -degree.get(node.id, 0),
                node.id,
            ),
        )[:MAX_INSIGHT_GRAPH_NODES]
        selected_ids = {node.id for node in ordered_nodes}
        relationship_priority = {
            "RELATED_INDICATOR": 0,
            "EVIDENCED_BY": 1,
            "MAPS_TO": 2,
        }
        ordered_relationships = sorted(
            (
                relationship
                for relationship in graph.relationships
                if relationship.source in selected_ids and relationship.target in selected_ids
            ),
            key=lambda relationship: (
                relationship_priority.get(relationship.type, 3),
                relationship.id,
            ),
        )[:MAX_INSIGHT_GRAPH_RELATIONSHIPS]
        return GraphResult(
            nodes=ordered_nodes,
            relationships=ordered_relationships,
            truncated=True,
            total_nodes=total_nodes,
            total_relationships=total_relationships,
        )
