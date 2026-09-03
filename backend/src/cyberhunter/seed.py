import logging
from datetime import UTC, datetime

from sqlalchemy import select

from cyberhunter.core.config import get_settings
from cyberhunter.core.logging import configure_logging
from cyberhunter.domain.enums import (
    CaseStatus,
    EvidenceKind,
    EvidenceStatus,
    ObservationType,
    Severity,
    UserRole,
)
from cyberhunter.infrastructure.database import SessionLocal
from cyberhunter.infrastructure.models import Case, Evidence, Observation
from cyberhunter.services.intelligence_service import IntelligenceService
from cyberhunter.services.user_service import UserService

logger = logging.getLogger(__name__)


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    with SessionLocal() as db:
        seed_development_data(db)
        db.commit()
    logger.info("seed_completed")


def seed_development_data(db) -> None:
    users = UserService(db)
    admin = users.get_by_email("admin@cyberhunter.dev")
    if admin is None:
        admin = users.create_user(
            email="admin@cyberhunter.dev",
            full_name="CYBERHUNTER Administrator",
            password="Cyberhunter!ChangeMe123",
            role=UserRole.admin,
        )
    analyst = users.get_by_email("analyst@cyberhunter.dev")
    if analyst is None:
        analyst = users.create_user(
            email="analyst@cyberhunter.dev",
            full_name="Release Candidate Analyst",
            password="Cyberhunter!Analyst123",
            role=UserRole.threat_hunter,
        )
    case = db.scalar(select(Case).where(Case.title == "RC Demo - Encoded PowerShell C2"))
    if case is None:
        case = Case(
            title="RC Demo - Encoded PowerShell C2",
            description=(
                "Development investigation seeded from sample Sysmon, Suricata, "
                "and Zeek telemetry for onboarding and integration testing."
            ),
            severity=Severity.high,
            status=CaseStatus.investigating,
            created_by_id=admin.id,
            assigned_to_id=analyst.id,
        )
        db.add(case)
        db.flush()
    existing_evidence = db.scalar(select(Evidence).where(Evidence.case_id == case.id))
    if existing_evidence is None:
        _seed_evidence(db, case, admin.id)
    IntelligenceService(db).extract_case_iocs(case.id)
    IntelligenceService(db).map_observations_to_mitre(case.id)


def _seed_evidence(db, case: Case, admin_id) -> None:
    observed_at = datetime(2026, 7, 11, 9, 15, tzinfo=UTC)
    evidence_items = [
        Evidence(
            case_id=case.id,
            kind=EvidenceKind.log,
            status=EvidenceStatus.active,
            source="sysmon",
            summary="Encoded PowerShell launched from workstation-01",
            content={
                "event_id": 1,
                "host": "workstation-01",
                "image": "powershell.exe",
                "command_line": "powershell -enc SQBFAFgA",
                "user": "ACME\\jane.analyst",
            },
            evidence_metadata={
                "observables": {
                    "host": "workstation-01",
                    "process": "powershell.exe",
                    "user": "ACME\\jane.analyst",
                    "command_line": "powershell -enc SQBFAFgA",
                }
            },
            tags=["endpoint", "powershell", "sysmon"],
            confidence=92,
            observed_at=observed_at,
            created_by_id=admin_id,
        ),
        Evidence(
            case_id=case.id,
            kind=EvidenceKind.network_event,
            status=EvidenceStatus.active,
            source="suricata",
            summary="ET MALWARE Possible Command and Control to malware.example",
            content={
                "src_ip": "10.10.5.23",
                "dest_ip": "203.0.113.10",
                "domain": "malware.example",
                "signature": "ET MALWARE Possible Command and Control",
            },
            evidence_metadata={
                "observables": {
                    "src_ip": "10.10.5.23",
                    "dest_ip": "203.0.113.10",
                    "domain": "malware.example",
                    "host": "workstation-01",
                }
            },
            tags=["c2", "suricata", "network"],
            confidence=95,
            observed_at=observed_at,
            created_by_id=admin_id,
        ),
        Evidence(
            case_id=case.id,
            kind=EvidenceKind.network_event,
            status=EvidenceStatus.active,
            source="zeek",
            summary="HTTP request to malware.example payload staging path",
            content={
                "id.orig_h": "10.10.5.23",
                "id.resp_h": "203.0.113.10",
                "host": "malware.example",
                "uri": "/stage/update.bin",
            },
            evidence_metadata={
                "observables": {
                    "src_ip": "10.10.5.23",
                    "dest_ip": "203.0.113.10",
                    "domain": "malware.example",
                    "file_path": "/stage/update.bin",
                }
            },
            tags=["zeek", "http", "staging"],
            confidence=88,
            observed_at=observed_at,
            created_by_id=admin_id,
        ),
    ]
    db.add_all(evidence_items)
    db.flush()
    observation = Observation(
        case_id=case.id,
        evidence_id=evidence_items[0].id,
        observation_type=ObservationType.behavior,
        value="Encoded PowerShell execution followed by suspicious external communication.",
        source="seed-data",
        observed_at=observed_at,
        observation_metadata={
            "supporting_evidence_ids": [str(item.id) for item in evidence_items],
            "explanation": "Seeded from representative endpoint and network telemetry.",
        },
        created_by_id=admin_id,
    )
    db.add(observation)
    db.flush()


if __name__ == "__main__":
    main()
