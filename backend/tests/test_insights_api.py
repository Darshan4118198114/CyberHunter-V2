from uuid import uuid4

from fastapi.testclient import TestClient

from cyberhunter.domain.enums import UserRole
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


def test_case_insights_are_evidence_backed_and_cross_linked(client: TestClient, db) -> None:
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

    response = client.get(f"/api/v1/insights/cases/{case_id}", headers=headers)
    assert response.status_code == 200
    body = response.json()

    risk = client.get(f"/api/v1/detection/cases/{case_id}/risk", headers=headers)
    assert body["threat_score"] == risk.json()["risk_score"]
    assert body["confidence_score"] == 80
    assert body["confidence_score"] == sum(
        item["contribution"] for item in body["confidence_factors"]
    )
    assert {
        item["label"]: item["contribution"] for item in body["confidence_factors"]
    } == {
        "Evidence reliability": 60,
        "Distinct source-label coverage": 0,
        "Observation coverage": 10,
        "Producer and event-time attribution": 10,
    }
    assert body["methodology"]["version"] == "case-insights-v1"

    consensus = body["agent_consensus"]
    assert consensus["total_agents"] == 10
    assert consensus["proposition"]
    assert consensus["agreeing_agents"] == sum(
        item["verdict"] == "agree" for item in consensus["agents"]
    )
    assert consensus["percentage"] == consensus["agreeing_agents"] * 10

    power_shell = next(
        item for item in body["mitre_techniques"] if item["technique_id"] == "T1059.001"
    )
    assert power_shell["name"] == "PowerShell"
    assert power_shell["tactic"] == "Execution"
    assert power_shell["evidence_ids"]
    assert power_shell["observation_ids"]

    provenance = body["evidence_provenance"][0]
    assert provenance["producer_agent"] == "Sysmon Telemetry Agent"
    assert provenance["producer_attribution"] == "inferred_from_source"
    assert provenance["created_by_id"]
    assert provenance["source"]
    assert body["timeline"]
    assert [item["step"] for item in body["reasoning_trace"]] == list(range(1, 8))

    graph = body["knowledge_graph"]
    assert any(node["type"] == "Alert" for node in graph["nodes"])
    assert any(node["type"] == "MITRE Technique" for node in graph["nodes"])
    assert any(rel["type"] == "EVIDENCED_BY" for rel in graph["relationships"])
    assert any(rel["type"] == "RELATED_INDICATOR" for rel in graph["relationships"])
    assert any(rel["type"] == "MAPS_TO" for rel in graph["relationships"])

    evidence = client.get(f"/api/v1/evidence?case_id={case_id}", headers=headers)
    assert evidence.status_code == 200
    assert evidence.json()[0]["producer_agent"] == "Sysmon Telemetry Agent"
    assert evidence.json()[0]["producer_attribution"] == "inferred_from_source"
    assert evidence.json()[0]["created_by_id"]

    original = evidence.json()[0]
    version = client.post(
        f"/api/v1/evidence/{original['id']}/versions",
        headers=headers,
        json={
            "kind": original["kind"],
            "source": original["source"],
            "summary": f"{original['summary']} verified revision",
            "content": original["content"],
            "metadata": original["metadata"],
            "tags": original["tags"],
            "confidence": original["confidence"],
            "observed_at": original["observed_at"],
            "change_summary": "Verified the immutable evidence version boundary.",
        },
    )
    assert version.status_code == 201
    revised = client.get(f"/api/v1/insights/cases/{case_id}", headers=headers)
    assert revised.status_code == 200
    revised_body = revised.json()
    scoped_ids = {
        evidence_id
        for item in revised_body["timeline"]
        for evidence_id in item["evidence_ids"]
    }
    scoped_ids.update(
        evidence_id
        for item in revised_body["mitre_techniques"]
        for evidence_id in item["evidence_ids"]
    )
    scoped_ids.update(
        evidence_id
        for item in revised_body["reasoning_trace"]
        for evidence_id in item["evidence_ids"]
    )
    active_ids = {item["evidence_id"] for item in revised_body["evidence_provenance"]}
    assert active_ids == {version.json()["id"]}
    assert original["id"] not in scoped_ids
    assert scoped_ids.issubset(active_ids)


def test_case_insights_handle_empty_and_missing_cases(client: TestClient, db) -> None:
    UserService(db).create_user(
        email="analyst@example.com",
        full_name="Case Analyst",
        password="StrongPassword123!",
        role=UserRole.analyst,
    )
    db.commit()
    headers = auth_headers(client, "analyst@example.com", "StrongPassword123!")

    case = client.post(
        "/api/v1/cases",
        headers=headers,
        json={
            "title": "Empty insight case",
            "description": "A case created to verify insufficient-data handling.",
            "severity": "medium",
        },
    )
    assert case.status_code == 201
    empty = client.get(f"/api/v1/insights/cases/{case.json()['id']}", headers=headers)
    assert empty.status_code == 200
    assert empty.json()["confidence_score"] == 0
    assert empty.json()["confidence_label"] == "Insufficient data"
    assert empty.json()["agent_consensus"]["total_agents"] == 10
    assert all(
        item["verdict"] == "insufficient_data"
        for item in empty.json()["agent_consensus"]["agents"]
    )

    benign_evidence = client.post(
        f"/api/v1/cases/{case.json()['id']}/evidence",
        headers=headers,
        json={
            "kind": "note",
            "source": "manual analyst entry",
            "summary": "Routine administrative change with no suspicious behavior",
            "content": {"change_ticket": "CHG-100"},
            "metadata": {},
            "tags": ["benign"],
            "confidence": 100,
            "observed_at": "2026-07-11T01:00:00Z",
        },
    )
    assert benign_evidence.status_code == 201
    benign = client.get(f"/api/v1/insights/cases/{case.json()['id']}", headers=headers)
    assert benign.status_code == 200
    assert benign.json()["threat_score"] == 0
    assert benign.json()["agent_consensus"]["agreeing_agents"] == 0

    investigation = client.post(
        f"/api/v1/cases/{case.json()['id']}/investigations",
        headers=headers,
        json={
            "title": "Malformed reference resilience",
            "hypothesis": "Verify that malformed evidence references cannot break the timeline.",
            "findings": {"supporting_evidence_ids": ["not-a-uuid", None, 42]},
        },
    )
    assert investigation.status_code == 201
    resilient = client.get(
        f"/api/v1/insights/cases/{case.json()['id']}",
        headers=headers,
    )
    assert resilient.status_code == 200
    assert any(item["event_type"] == "investigation" for item in resilient.json()["timeline"])

    response = client.get(f"/api/v1/insights/cases/{uuid4()}", headers=headers)
    assert response.status_code == 404
