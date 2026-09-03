from collections import defaultdict
from uuid import UUID

from neo4j import Driver
from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import EvidenceStatus
from cyberhunter.infrastructure.models import Case, Evidence, Investigation
from cyberhunter.schemas.graph import CampaignRead, GraphNode, GraphRelationship, GraphResult


class GraphService:
    def __init__(self, db: Session, driver: Driver | None):
        self.db = db
        self.driver = driver

    def ensure_constraints(self) -> None:
        if self.driver is None:
            return
        statements = [
            (
                "CREATE CONSTRAINT ch_entity_id IF NOT EXISTS "
                "FOR (n:CyberHunterEntity) REQUIRE n.id IS UNIQUE"
            ),
            "CREATE INDEX ch_entity_type IF NOT EXISTS FOR (n:CyberHunterEntity) ON (n.type)",
            "CREATE INDEX ch_entity_value IF NOT EXISTS FOR (n:CyberHunterEntity) ON (n.value)",
        ]
        with self.driver.session() as session:
            for statement in statements:
                session.run(statement)

    def sync_case(self, case_id: UUID) -> tuple[int, int]:
        case = self.db.get(Case, case_id)
        if case is None:
            raise DomainError("Case not found", "The graph case scope does not exist.", 404)
        evidence = list(
            self.db.scalars(
                select(Evidence).where(
                    Evidence.case_id == case.id,
                    Evidence.status == EvidenceStatus.active,
                )
            )
        )
        investigations = list(
            self.db.scalars(select(Investigation).where(Investigation.case_id == case.id))
        )
        if self.driver is None:
            graph = self._database_case_graph(case, evidence, investigations)
            return len(graph.nodes), len(graph.relationships)
        node_count = 0
        relationship_count = 0
        self.ensure_constraints()
        with self.driver.session() as session:
            session.execute_write(
                self._merge_node,
                "Case",
                str(case.id),
                case.title,
                {"status": case.status.value, "severity": case.severity.value},
            )
            node_count += 1
            for investigation in investigations:
                session.execute_write(
                    self._merge_node,
                    "Investigation",
                    str(investigation.id),
                    investigation.title,
                    {"status": investigation.status.value},
                )
                session.execute_write(
                    self._merge_relationship,
                    str(case.id),
                    str(investigation.id),
                    "CONTAINS",
                    {"source": "investigation"},
                )
                node_count += 1
                relationship_count += 1
            for item in evidence:
                session.execute_write(
                    self._merge_node,
                    "Evidence",
                    str(item.id),
                    item.summary,
                    {"kind": item.kind.value, "confidence": item.confidence},
                )
                session.execute_write(
                    self._merge_relationship,
                    str(case.id),
                    str(item.id),
                    "CONTAINS",
                    {"source": "evidence"},
                )
                node_count += 1
                relationship_count += 1
                for node_type, value in self._observables(item):
                    entity_id = f"{node_type}:{value}".lower()
                    session.execute_write(
                        self._merge_node,
                        node_type,
                        entity_id,
                        value,
                        {"value": value},
                    )
                    relationship_type = self._relationship_for(node_type)
                    session.execute_write(
                        self._merge_relationship,
                        str(item.id),
                        entity_id,
                        relationship_type,
                        {"evidence_id": str(item.id)},
                    )
                    node_count += 1
                    relationship_count += 1
        return node_count, relationship_count

    def search(self, query: str, limit: int = 100) -> GraphResult:
        if self.driver is None:
            return self._database_search(query, limit)
        cypher, params = self._natural_filter(query, limit)
        with self.driver.session() as session:
            records = session.run(cypher, **params)
            nodes: dict[str, GraphNode] = {}
            relationships: dict[str, GraphRelationship] = {}
            for record in records:
                for node in record.get("nodes", []):
                    node_id = str(node.get("id"))
                    nodes[node_id] = GraphNode(
                        id=node_id,
                        label=str(node.get("label", node_id)),
                        type=str(node.get("type", "Unknown")),
                        properties=dict(node),
                    )
                for rel in record.get("relationships", []):
                    rel_id = str(rel.element_id)
                    relationships[rel_id] = GraphRelationship(
                        id=rel_id,
                        source=str(rel.start_node.get("id")),
                        target=str(rel.end_node.get("id")),
                        type=rel.type,
                        properties=dict(rel),
                    )
            return GraphResult(
                nodes=list(nodes.values()),
                relationships=list(relationships.values()),
            )

    def case_graph(self, case_id: UUID) -> GraphResult:
        case = self.db.get(Case, case_id)
        if case is None:
            raise DomainError("Case not found", "The graph case scope does not exist.", 404)
        if self.driver is None:
            evidence = list(
                self.db.scalars(
                    select(Evidence).where(
                        Evidence.case_id == case.id,
                        Evidence.status == EvidenceStatus.active,
                    )
                )
            )
            investigations = list(
                self.db.scalars(select(Investigation).where(Investigation.case_id == case.id))
            )
            return self._database_case_graph(case, evidence, investigations)
        return self.search(f"case {case_id}", limit=250)

    def _database_search(self, query: str, limit: int) -> GraphResult:
        value = query.strip()
        lowered = value.lower()
        if lowered.startswith("case "):
            try:
                return self.case_graph(UUID(value.split(maxsplit=1)[1]))
            except ValueError:
                return GraphResult(nodes=[], relationships=[])

        requested_type: str | None = None
        needle = lowered
        for node_type in ("host", "user", "ip", "domain", "process", "file", "registry"):
            if lowered.startswith(f"{node_type} "):
                requested_type = "IP" if node_type == "ip" else node_type.title()
                needle = value.split(maxsplit=1)[1].lower()
                break

        nodes: dict[str, GraphNode] = {}
        relationships: dict[str, GraphRelationship] = {}
        cases = list(self.db.scalars(select(Case).order_by(Case.updated_at.desc())))
        for case in cases:
            evidence = list(
                self.db.scalars(
                    select(Evidence).where(
                        Evidence.case_id == case.id,
                        Evidence.status == EvidenceStatus.active,
                    )
                )
            )
            investigations = list(
                self.db.scalars(select(Investigation).where(Investigation.case_id == case.id))
            )
            graph = self._database_case_graph(case, evidence, investigations)
            matching = [
                node
                for node in graph.nodes
                if (requested_type is None or node.type == requested_type)
                and needle in f"{node.label} {node.properties.get('value', '')}".lower()
            ]
            if not matching:
                continue
            for node in graph.nodes:
                if len(nodes) >= limit:
                    break
                nodes[node.id] = node
            for relationship in graph.relationships:
                if relationship.source in nodes and relationship.target in nodes:
                    relationships[relationship.id] = relationship
            if len(nodes) >= limit:
                break
        return GraphResult(nodes=list(nodes.values()), relationships=list(relationships.values()))

    def _database_case_graph(
        self,
        case: Case,
        evidence: list[Evidence],
        investigations: list[Investigation],
    ) -> GraphResult:
        case_id = str(case.id)
        nodes: dict[str, GraphNode] = {
            case_id: GraphNode(
                id=case_id,
                label=case.title,
                type="Case",
                properties={"status": case.status.value, "severity": case.severity.value},
            )
        }
        relationships: dict[str, GraphRelationship] = {}
        for investigation in investigations:
            node_id = str(investigation.id)
            nodes[node_id] = GraphNode(
                id=node_id,
                label=investigation.title,
                type="Investigation",
                properties={"status": investigation.status.value},
            )
            relationship_id = f"{case_id}:CONTAINS:{node_id}"
            relationships[relationship_id] = GraphRelationship(
                id=relationship_id,
                source=case_id,
                target=node_id,
                type="CONTAINS",
                properties={"source": "investigation"},
            )
        for item in evidence:
            evidence_id = str(item.id)
            nodes[evidence_id] = GraphNode(
                id=evidence_id,
                label=item.summary,
                type="Evidence",
                properties={"kind": item.kind.value, "confidence": item.confidence},
            )
            relationship_id = f"{case_id}:CONTAINS:{evidence_id}"
            relationships[relationship_id] = GraphRelationship(
                id=relationship_id,
                source=case_id,
                target=evidence_id,
                type="CONTAINS",
                properties={"source": "evidence"},
            )
            for node_type, observable_value in self._observables(item):
                observable_id = f"{node_type}:{observable_value}".lower()
                nodes[observable_id] = GraphNode(
                    id=observable_id,
                    label=observable_value,
                    type=node_type,
                    properties={"value": observable_value},
                )
                relationship_type = self._relationship_for(node_type)
                observable_relationship_id = (
                    f"{evidence_id}:{relationship_type}:{observable_id}"
                )
                relationships[observable_relationship_id] = GraphRelationship(
                    id=observable_relationship_id,
                    source=evidence_id,
                    target=observable_id,
                    type=relationship_type,
                    properties={"evidence_id": evidence_id},
                )
        return GraphResult(nodes=list(nodes.values()), relationships=list(relationships.values()))

    def campaigns(self) -> list[CampaignRead]:
        evidence = list(
            self.db.scalars(select(Evidence).where(Evidence.status == EvidenceStatus.active))
        )
        grouped: dict[tuple[str, str], list[Evidence]] = defaultdict(list)
        for item in evidence:
            for key, value in self._observables(item):
                if key not in {"IP", "Domain", "File"}:
                    continue
                grouped[(key, value)].append(item)
        campaigns: list[CampaignRead] = []
        for (observable_type, value), items in grouped.items():
            case_ids = sorted({str(item.case_id) for item in items})
            if len(case_ids) < 2:
                continue
            campaigns.append(
                CampaignRead(
                    campaign_key=f"{observable_type}:{value}",
                    observable_type=observable_type,
                    observable_value=value,
                    case_ids=case_ids,
                    evidence_ids=[str(item.id) for item in items],
                    description=(
                        f"{observable_type} {value} appears across "
                        f"{len(case_ids)} cases and may indicate campaign activity."
                    ),
                )
            )
        return campaigns

    @staticmethod
    def _merge_node(tx, node_type: str, node_id: str, label: str, properties: dict) -> None:
        safe_type = "".join(ch for ch in node_type if ch.isalnum())
        tx.run(
            f"""
            MERGE (n:CyberHunterEntity:{safe_type} {{id: $id}})
            SET n.type = $type, n.label = $label, n += $properties
            """,
            id=node_id,
            type=node_type,
            label=label,
            properties=properties,
        )

    @staticmethod
    def _merge_relationship(
        tx,
        source_id: str,
        target_id: str,
        relationship_type: str,
        properties: dict,
    ) -> None:
        safe_type = "".join(ch for ch in relationship_type if ch.isalnum() or ch == "_")
        tx.run(
            f"""
            MATCH (source:CyberHunterEntity {{id: $source_id}})
            MATCH (target:CyberHunterEntity {{id: $target_id}})
            MERGE (source)-[r:{safe_type}]->(target)
            SET r.type = $relationship_type
            SET r += $properties
            """,
            source_id=source_id,
            target_id=target_id,
            relationship_type=relationship_type,
            properties=properties,
        )

    def _natural_filter(self, query: str, limit: int) -> tuple[str, dict]:
        value = query.strip()
        lowered = value.lower()
        params = {"value": value, "contains": f".*{value}.*", "limit": limit}
        if lowered.startswith("case "):
            case_id = value.split(maxsplit=1)[1]
            params["case_id"] = case_id
            return (
                """
                MATCH path=(c:CyberHunterEntity {id: $case_id})-[*0..2]-(n)
                WITH nodes(path) AS nodes, relationships(path) AS relationships
                LIMIT $limit
                RETURN nodes, relationships
                """,
                params,
            )
        for node_type in ("host", "user", "ip", "domain", "process", "file", "registry"):
            if lowered.startswith(f"{node_type} "):
                params["type"] = "IP" if node_type == "ip" else node_type.title()
                params["needle"] = value.split(maxsplit=1)[1].lower()
                return (
                    """
                    MATCH path=(n:CyberHunterEntity)-[*0..2]-(m)
                    WHERE n.type = $type AND toLower(coalesce(n.value, n.label)) CONTAINS $needle
                    WITH nodes(path) AS nodes, relationships(path) AS relationships
                    LIMIT $limit
                    RETURN nodes, relationships
                    """,
                    params,
                )
        return (
            """
            MATCH path=(n:CyberHunterEntity)-[*0..1]-(m)
            WHERE toLower(coalesce(n.value, n.label, n.id)) CONTAINS toLower($value)
            WITH nodes(path) AS nodes, relationships(path) AS relationships
            LIMIT $limit
            RETURN nodes, relationships
            """,
            params,
        )

    def _observables(self, evidence: Evidence) -> list[tuple[str, str]]:
        observables = evidence.evidence_metadata.get("observables", {})
        if not isinstance(observables, dict):
            return []
        mapped: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for key, value in observables.items():
            node_type = self._node_type_for(str(key))
            if node_type and value:
                pair = (node_type, str(value))
                if pair not in seen:
                    mapped.append(pair)
                    seen.add(pair)
        return mapped

    def _node_type_for(self, key: str) -> str | None:
        lowered = key.lower()
        if "ip" in lowered:
            return "IP"
        if "host" in lowered or "computer" in lowered:
            return "Host"
        if "user" in lowered:
            return "User"
        if "domain" in lowered:
            return "Domain"
        if "process" in lowered or "command" in lowered:
            return "Process"
        if "file" in lowered or "hash" in lowered:
            return "File"
        if "registry" in lowered:
            return "Registry"
        return None

    def _relationship_for(self, node_type: str) -> str:
        return {
            "IP": "CONNECTED",
            "Domain": "COMMUNICATED",
            "Process": "EXECUTED",
            "File": "CREATED",
            "Registry": "MODIFIED",
            "Host": "CONNECTED",
            "User": "EXECUTED",
        }.get(node_type, "INDICATES")
