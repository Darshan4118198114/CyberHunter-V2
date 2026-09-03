import json
import re
from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.domain.enums import EvidenceStatus, IOCType
from cyberhunter.infrastructure.models import (
    IOC,
    Evidence,
    MitreTechnique,
    Observation,
    ObservationMitreMapping,
)
from cyberhunter.intelligence.plugins import threat_intel_registry
from cyberhunter.schemas.intelligence import AffectedAssetRead

IOC_PATTERNS: tuple[tuple[IOCType, re.Pattern[str]], ...] = (
    (IOCType.hash, re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")),
    (IOCType.url, re.compile(r"https?://[^\s\"'<>]+")),
    (IOCType.email, re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (IOCType.registry, re.compile(r"\bHK(?:LM|CU|CR|U|CC)\\[^\s\"']+")),
    (IOCType.domain, re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")),
)

MITRE_SEED = (
    {
        "technique_id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts.",
        "keywords": ["powershell", "encoded execution", "-enc"],
    },
    {
        "technique_id": "T1055",
        "name": "Process Injection",
        "tactic": "Defense Evasion",
        "description": "Adversaries may inject code into processes.",
        "keywords": ["injection", "remote thread", "process hollowing"],
    },
    {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols.",
        "keywords": ["command and control", "c2", "suricata", "beacon"],
    },
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use repeated authentication attempts.",
        "keywords": ["failed", "brute", "password"],
    },
)


class IntelligenceService:
    def __init__(self, db: Session):
        self.db = db

    def ensure_mitre_seed(self) -> None:
        for item in MITRE_SEED:
            existing = self.db.scalar(
                select(MitreTechnique).where(MitreTechnique.technique_id == item["technique_id"])
            )
            if existing is None:
                self.db.add(
                    MitreTechnique(
                        technique_id=item["technique_id"],
                        name=item["name"],
                        tactic=item["tactic"],
                        description=item["description"],
                        detection_pattern={"keywords": item["keywords"]},
                    )
                )
        self.db.flush()

    def extract_case_iocs(self, case_id: UUID) -> list[IOC]:
        evidence = list(
            self.db.scalars(
                select(Evidence).where(
                    Evidence.case_id == case_id,
                    Evidence.status == EvidenceStatus.active,
                )
            )
        )
        extracted: list[IOC] = []
        seen: set[tuple[IOCType, str]] = set()
        for item in evidence:
            for ioc_type, value in self._candidate_iocs(item):
                normalized = self._normalize_ioc(ioc_type, value)
                if normalized is None or (ioc_type, normalized) in seen:
                    continue
                seen.add((ioc_type, normalized))
                extracted.append(self._upsert_ioc(ioc_type, value, normalized, item))
        self.db.flush()
        return extracted

    def list_iocs(
        self,
        *,
        ioc_type: IOCType | None = None,
        query: str | None = None,
    ) -> list[IOC]:
        stmt = select(IOC).order_by(IOC.updated_at.desc())
        if ioc_type is not None:
            stmt = stmt.where(IOC.ioc_type == ioc_type)
        if query:
            stmt = stmt.where(IOC.normalized_value.contains(query.lower()))
        return list(self.db.scalars(stmt))

    def map_observations_to_mitre(
        self,
        case_id: UUID | None = None,
    ) -> list[ObservationMitreMapping]:
        self.ensure_mitre_seed()
        observations_stmt = select(Observation)
        if case_id is not None:
            observations_stmt = observations_stmt.where(Observation.case_id == case_id)
        observations = list(self.db.scalars(observations_stmt))
        techniques = list(self.db.scalars(select(MitreTechnique)))
        mappings: list[ObservationMitreMapping] = []
        for observation in observations:
            supporting_evidence_text = (
                self._evidence_text(observation.evidence)
                if observation.evidence is not None
                else ""
            )
            text = (
                f"{observation.value} {observation.source} "
                f"{observation.observation_metadata} {supporting_evidence_text}"
            ).lower()
            for technique in techniques:
                keywords = technique.detection_pattern.get("keywords", [])
                if any(str(keyword).lower() in text for keyword in keywords):
                    existing = self.db.scalar(
                        select(ObservationMitreMapping).where(
                            ObservationMitreMapping.observation_id == observation.id,
                            ObservationMitreMapping.technique_id == technique.id,
                        )
                    )
                    if existing is not None:
                        mappings.append(existing)
                        continue
                    mapping = ObservationMitreMapping(
                        observation_id=observation.id,
                        technique_id=technique.id,
                        confidence=80,
                        rationale=(
                            f"Observation {observation.id} contains behavior matching "
                            f"{technique.technique_id}."
                        ),
                    )
                    self.db.add(mapping)
                    mappings.append(mapping)
        self.db.flush()
        return mappings

    def mitre_matrix(self) -> dict[str, list[MitreTechnique]]:
        self.ensure_mitre_seed()
        techniques = list(
            self.db.scalars(select(MitreTechnique).order_by(MitreTechnique.tactic))
        )
        matrix: dict[str, list[MitreTechnique]] = defaultdict(list)
        for technique in techniques:
            matrix[technique.tactic].append(technique)
        return dict(matrix)

    def affected_assets(self) -> list[AffectedAssetRead]:
        evidence = list(
            self.db.scalars(select(Evidence).where(Evidence.status == EvidenceStatus.active))
        )
        grouped: dict[tuple[str, str], list[Evidence]] = defaultdict(list)
        for item in evidence:
            observables = item.evidence_metadata.get("observables", {})
            if not isinstance(observables, dict):
                continue
            for key in ("host", "hostname", "user", "account"):
                value = str(observables.get(key, "")).strip()
                if value:
                    asset_type = "host" if key in {"host", "hostname"} else "identity"
                    grouped[(asset_type, value.lower())].append(item)
            for key in ("src_ip", "dest_ip"):
                value = str(observables.get(key, "")).strip()
                try:
                    parsed_ip = ip_address(value)
                except ValueError:
                    continue
                if parsed_ip.is_private:
                    grouped[("internal_ip", parsed_ip.compressed)].append(item)

        iocs = list(self.db.scalars(select(IOC)))
        assets: list[AffectedAssetRead] = []
        for (asset_type, value), items in grouped.items():
            unique_case_ids = list(dict.fromkeys(item.case_id for item in items))
            suspicious = any(
                any(
                    token in self._evidence_text(item)
                    for token in ("malware", "ransomware", "mimikatz", "encoded", " -enc")
                )
                for item in items
            )
            supporting_iocs = [
                item.id for item in iocs if item.normalized_value.lower() == value.lower()
            ]
            assets.append(
                AffectedAssetRead(
                    asset_type=asset_type,
                    value=value,
                    case_ids=unique_case_ids,
                    risk="high" if suspicious else "review",
                    supporting_ioc_ids=supporting_iocs,
                )
            )
        return assets

    def enrich_ioc(self, ioc: IOC) -> list:
        return threat_intel_registry.enrich(ioc.ioc_type, ioc.value)

    def _upsert_ioc(
        self,
        ioc_type: IOCType,
        value: str,
        normalized: str,
        evidence: Evidence,
    ) -> IOC:
        existing = self.db.scalar(
            select(IOC).where(IOC.ioc_type == ioc_type, IOC.normalized_value == normalized)
        )
        now = evidence.observed_at or datetime.now(UTC)
        enrichments = threat_intel_registry.enrich(ioc_type, normalized)
        confidence = max([item.confidence for item in enrichments], default=65)
        context = {
            "providers": [item.provider for item in enrichments],
            "enrichments": [item.__dict__ for item in enrichments],
            "assessment": "unverified_indicator",
            "occurrences": [
                {"case_id": str(evidence.case_id), "evidence_id": str(evidence.id)}
            ],
        }
        if existing is not None:
            existing.last_seen_at = now
            existing.confidence = max(existing.confidence, confidence)
            occurrences = list(existing.context.get("occurrences", []))
            occurrence = {"case_id": str(evidence.case_id), "evidence_id": str(evidence.id)}
            if occurrence not in occurrences:
                occurrences.append(occurrence)
            existing.context = {**existing.context, **context, "occurrences": occurrences}
            return existing
        ioc = IOC(
            ioc_type=ioc_type,
            value=value,
            normalized_value=normalized,
            source="ioc-extractor",
            confidence=confidence,
            first_seen_at=now,
            last_seen_at=now,
            context=context,
            evidence_id=evidence.id,
            case_id=evidence.case_id,
        )
        self.db.add(ioc)
        return ioc

    def _candidate_iocs(self, evidence: Evidence) -> list[tuple[IOCType, str]]:
        candidates: list[tuple[IOCType, str]] = []
        observables = evidence.evidence_metadata.get("observables", {})
        observable_types = {
            "src_ip": IOCType.ip,
            "dest_ip": IOCType.ip,
            "ip": IOCType.ip,
            "domain": IOCType.domain,
            "url": IOCType.url,
            "email": IOCType.email,
            "hash": IOCType.hash,
            "file_hash": IOCType.hash,
            "registry": IOCType.registry,
            "service": IOCType.service,
        }
        if isinstance(observables, dict):
            for key, ioc_type in observable_types.items():
                value = observables.get(key)
                if value:
                    candidates.append((ioc_type, str(value)))

        text = " ".join(
            [
                evidence.summary,
                evidence.source,
                json.dumps(evidence.content, sort_keys=True, default=str),
                json.dumps(evidence.evidence_metadata, sort_keys=True, default=str),
            ]
        ).replace("[.]", ".").replace("(.)", ".")
        for ioc_type, pattern in IOC_PATTERNS:
            candidates.extend((ioc_type, match) for match in pattern.findall(text))
        candidates.extend(
            (IOCType.ip, match)
            for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        )
        return candidates

    def _normalize_ioc(self, ioc_type: IOCType, value: str) -> str | None:
        candidate = value.strip().strip(".,;)]}\"").lower()
        if not candidate:
            return None
        if ioc_type == IOCType.ip:
            try:
                parsed = ip_address(candidate)
            except ValueError:
                return None
            if parsed.is_unspecified or parsed.is_multicast:
                return None
            return parsed.compressed
        if ioc_type == IOCType.url:
            parsed_url = urlsplit(candidate)
            if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
                return None
            return candidate
        if ioc_type == IOCType.domain:
            if "@" in candidate or candidate.startswith("http"):
                return None
            candidate = candidate.rstrip(".")
            try:
                encoded = candidate.encode("idna").decode("ascii")
            except UnicodeError:
                return None
            labels = encoded.split(".")
            if len(labels) < 2 or any(
                not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                for label in labels
            ):
                return None
            if labels[-1] in {
                "bat",
                "cmd",
                "csv",
                "dll",
                "exe",
                "json",
                "log",
                "ps1",
                "sys",
                "txt",
            }:
                return None
            return encoded
        if ioc_type == IOCType.hash:
            if len(candidate) not in {32, 40, 64} or not re.fullmatch(r"[a-f0-9]+", candidate):
                return None
        if ioc_type == IOCType.email and "@" not in candidate:
            return None
        return candidate

    def _evidence_text(self, evidence: Evidence) -> str:
        return " ".join(
            [
                evidence.summary,
                evidence.source,
                " ".join(evidence.tags),
                json.dumps(evidence.content, sort_keys=True, default=str),
                json.dumps(evidence.evidence_metadata, sort_keys=True, default=str),
            ]
        ).lower()
