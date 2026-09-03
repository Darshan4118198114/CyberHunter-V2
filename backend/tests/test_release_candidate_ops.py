import json
from pathlib import Path

from sqlalchemy import func, select

from cyberhunter.domain.enums import TelemetryFormat, TelemetrySource
from cyberhunter.infrastructure.models import IOC, Case, Evidence, User
from cyberhunter.ingestion.registry import parser_registry
from cyberhunter.openapi_export import export_openapi
from cyberhunter.schemas.auth import UserRead
from cyberhunter.seed import seed_development_data


def test_seed_data_is_idempotent_and_evidence_centric(db) -> None:
    seed_development_data(db)
    seed_development_data(db)
    db.commit()

    user_count = db.execute(select(func.count()).select_from(User)).scalar_one()
    case_count = db.execute(select(func.count()).select_from(Case)).scalar_one()
    evidence_count = db.execute(select(func.count()).select_from(Evidence)).scalar_one()
    ioc_count = db.execute(select(func.count()).select_from(IOC)).scalar_one()

    assert user_count == 2
    assert case_count == 1
    assert evidence_count == 3
    assert ioc_count >= 2
    for user in db.scalars(select(User)).all():
        assert UserRead.model_validate(user).email.endswith("@cyberhunter.dev")


def test_openapi_export_writes_versioned_contract(tmp_path: Path) -> None:
    output = tmp_path / "openapi.json"
    export_openapi(output)

    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["info"]["version"] == "1.0.0"
    assert "/api/v1/assistant/cases/{case_id}/summary" in document["paths"]
    assert "/api/v1/enterprise/dashboard" in document["paths"]


def test_sample_telemetry_files_parse() -> None:
    samples = Path(__file__).resolve().parents[2] / "samples" / "telemetry"
    parser = parser_registry.get(TelemetrySource.sysmon)
    sysmon = parser.normalize(parser.parse(
        (samples / "sysmon-powershell.jsonl").read_bytes(),
        TelemetryFormat.jsonl,
    )[0])
    assert sysmon.observables["host"] == "workstation-01"

    parser = parser_registry.get(TelemetrySource.suricata)
    suricata = parser.normalize(parser.parse(
        (samples / "suricata-eve.jsonl").read_bytes(),
        TelemetryFormat.jsonl,
    )[0])
    assert suricata.observables["dest_ip"] == "203.0.113.10"

    parser = parser_registry.get(TelemetrySource.zeek)
    zeek = parser.normalize(
        parser.parse((samples / "zeek-http.json").read_bytes(), TelemetryFormat.json)[0]
    )
    assert zeek.observables["domain"] == "malware.example"
