from uuid import UUID

from fastapi.testclient import TestClient

from cyberhunter.domain.enums import UserRole
from cyberhunter.infrastructure.models import TelemetryIngestion
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


def test_ingestion_pipeline_creates_evidence(client: TestClient, db) -> None:
    UserService(db).create_user(
        email="hunter@example.com",
        full_name="Threat Hunter",
        password="StrongPassword123!",
        role=UserRole.threat_hunter,
    )
    db.commit()
    headers = auth_headers(client, "hunter@example.com", "StrongPassword123!")

    plugins = client.get("/api/v1/ingestion/plugins", headers=headers)
    assert plugins.status_code == 200
    assert any(plugin["source_type"] == "suricata" for plugin in plugins.json())

    payload = (
        '{"timestamp":"2026-07-11T00:00:00Z","event_type":"alert",'
        '"src_ip":"10.0.0.5","dest_ip":"203.0.113.10",'
        '"alert":{"signature":"ET MALWARE Possible Command and Control",'
        '"category":"Malware Command and Control"}}\n'
    )
    upload = client.post(
        "/api/v1/ingestion/upload",
        headers=headers,
        data={
            "source_type": "suricata",
            "file_format": "jsonl",
            "process_now": "true",
        },
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert upload.status_code == 202
    body = upload.json()
    assert body["status"] == "completed"
    assert body["accepted_records"] == 1
    assert db.get(TelemetryIngestion, UUID(body["id"])).payload is None

    ingestions = client.get("/api/v1/ingestion", headers=headers)
    assert ingestions.status_code == 200

    evidence = client.get("/api/v1/evidence?query=Suricata", headers=headers)
    assert evidence.status_code == 200
    assert len(evidence.json()) == 1


def test_detection_engine_builds_observations_investigation_and_timeline(
    client: TestClient,
    db,
) -> None:
    UserService(db).create_user(
        email="hunter@example.com",
        full_name="Threat Hunter",
        password="StrongPassword123!",
        role=UserRole.threat_hunter,
    )
    db.commit()
    headers = auth_headers(client, "hunter@example.com", "StrongPassword123!")

    upload = client.post(
        "/api/v1/ingestion/upload",
        headers=headers,
        data={
            "source_type": "sysmon",
            "file_format": "jsonl",
            "process_now": "true",
        },
        files={
            "file": (
                "sysmon.jsonl",
                (
                    '{"EventID":1,"UtcTime":"2026-07-11T00:00:00Z",'
                    '"Computer":"host-01","Image":"powershell.exe",'
                    '"CommandLine":"powershell -enc AAAA"}\n'
                ),
                "application/json",
            )
        },
    )
    assert upload.status_code == 202
    case_id = upload.json()["case_id"]

    detection = client.post(
        "/api/v1/detection/run",
        headers=headers,
        json={"case_id": case_id},
    )
    assert detection.status_code == 201
    assert detection.json()["observations"]
    assert detection.json()["investigation"]["findings"]["supporting_evidence_ids"]

    observations = client.get(f"/api/v1/detection/observations?case_id={case_id}", headers=headers)
    assert observations.status_code == 200
    assert len(observations.json()) >= 1

    risk = client.get(f"/api/v1/detection/cases/{case_id}/risk", headers=headers)
    assert risk.status_code == 200
    assert risk.json()["supporting_evidence_ids"]

    timeline = client.get(f"/api/v1/detection/cases/{case_id}/timeline", headers=headers)
    assert timeline.status_code == 200
    assert len(timeline.json()) >= 2

    correlations = client.get(
        f"/api/v1/detection/cases/{case_id}/correlations",
        headers=headers,
    )
    assert correlations.status_code == 200

    links = client.get(f"/api/v1/detection/cases/{case_id}/links", headers=headers)
    assert links.status_code == 200

    runs = client.get(f"/api/v1/detection/runs?case_id={case_id}", headers=headers)
    assert runs.status_code == 200
    assert len(runs.json()) == 1

    repeated = client.post(
        "/api/v1/detection/run",
        headers=headers,
        json={"case_id": case_id},
    )
    assert repeated.status_code == 201
    assert repeated.json()["detection_run"]["generated_observation_ids"] == []
