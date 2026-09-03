from collections.abc import Generator

from fastapi.testclient import TestClient

from cyberhunter.api.v1.endpoints.search import get_elasticsearch_client
from cyberhunter.domain.enums import UserRole
from cyberhunter.main import app
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


class FailingSearchClient:
    def search(self, *args, **kwargs):
        raise RuntimeError("elasticsearch unavailable")

    def index(self, *args, **kwargs):
        return {"result": "created"}

    def close(self) -> None:
        return None


def override_elasticsearch() -> Generator[FailingSearchClient, None, None]:
    yield FailingSearchClient()


def test_assistant_returns_evidence_cited_guidance(client: TestClient, db) -> None:
    UserService(db).create_user(
        email="hunter@example.com",
        full_name="Threat Hunter",
        password="StrongPassword123!",
        role=UserRole.threat_hunter,
    )
    db.commit()
    headers = auth_headers(client, "hunter@example.com", "StrongPassword123!")
    historical_case = _create_case(client, headers, "Historical c2 campaign")
    historical_evidence = _add_evidence(
        client,
        headers,
        historical_case,
        "Historical connection to malware.example",
    )
    current_case = _create_case(client, headers, "Current encoded PowerShell case")
    current_evidence = _add_evidence(
        client,
        headers,
        current_case,
        "Encoded PowerShell connected to malware.example",
    )
    detection = client.post(
        "/api/v1/detection/run",
        headers=headers,
        json={"case_id": current_case},
    )
    assert detection.status_code == 201

    summary = client.get(f"/api/v1/assistant/cases/{current_case}/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["supporting_evidence"][0]["evidence_id"] == current_evidence

    explanation = client.get(f"/api/v1/assistant/cases/{current_case}/explain", headers=headers)
    assert explanation.status_code == 200
    assert explanation.json()["reasoning_steps"]

    paths = client.get(f"/api/v1/assistant/cases/{current_case}/paths", headers=headers)
    assert paths.status_code == 200
    assert paths.json()

    prediction = client.get(f"/api/v1/assistant/cases/{current_case}/next-step", headers=headers)
    assert prediction.status_code == 200
    assert prediction.json()["supporting_evidence"]

    recommendations = client.get(
        f"/api/v1/assistant/cases/{current_case}/recommendations",
        headers=headers,
    )
    assert recommendations.status_code == 200
    assert recommendations.json()[0]["requires_human_approval"] is True

    attack_dna = client.get(f"/api/v1/assistant/cases/{current_case}/attack-dna", headers=headers)
    assert attack_dna.status_code == 200
    assert attack_dna.json()[0]["historical_case_id"] == historical_case
    assert historical_evidence in attack_dna.json()[0]["supporting_evidence_ids"]

    report = client.get(
        f"/api/v1/assistant/cases/{current_case}/report?fmt=json",
        headers=headers,
    )
    assert report.status_code == 200
    assert report.json()["recommendations"]


def test_enterprise_endpoints_and_search_fallback(client: TestClient, db) -> None:
    app.dependency_overrides[get_elasticsearch_client] = override_elasticsearch
    UserService(db).create_user(
        email="admin@example.com",
        full_name="Admin User",
        password="StrongPassword123!",
        role=UserRole.admin,
    )
    db.commit()
    headers = auth_headers(client, "admin@example.com", "StrongPassword123!")
    case_id = _create_case(client, headers, "Enterprise search case")
    _add_evidence(client, headers, case_id, "Malware domain evidence for search")

    dashboard = client.get("/api/v1/enterprise/dashboard", headers=headers)
    assert dashboard.status_code == 200
    assert dashboard.json()["metrics"]

    plugins = client.get("/api/v1/enterprise/plugins", headers=headers)
    assert plugins.status_code == 200
    assert any(plugin["category"] == "assistant" for plugin in plugins.json())

    configuration = client.get("/api/v1/enterprise/configuration", headers=headers)
    assert configuration.status_code == 200
    assert configuration.json()["integrations"]["elasticsearch"] == "configured"

    search = client.post(
        "/api/v1/search",
        headers=headers,
        json={"query": "Malware", "case_id": case_id},
    )
    assert search.status_code == 200
    assert search.json()["backend"] == "database_fallback"
    assert search.json()["hits"]

    queued = client.post(f"/api/v1/search/index/cases/{case_id}/queue", headers=headers)
    assert queued.status_code == 200
    assert queued.json()["status"] == "queued"
    app.dependency_overrides.pop(get_elasticsearch_client, None)


def _create_case(client: TestClient, headers: dict[str, str], title: str) -> str:
    response = client.post(
        "/api/v1/cases",
        headers=headers,
        json={
            "title": title,
            "description": "Case used for assistant and enterprise API verification.",
            "severity": "high",
        },
    )
    assert response.status_code == 201
    return response.json()["id"]


def _add_evidence(
    client: TestClient,
    headers: dict[str, str],
    case_id: str,
    summary: str,
) -> str:
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        json={
            "kind": "network_event",
            "source": "suricata",
            "summary": summary,
            "content": {
                "domain": "malware.example",
                "dest_ip": "203.0.113.10",
                "command_line": "powershell -enc AAAA",
            },
            "metadata": {
                "observables": {
                    "domain": "malware.example",
                    "dest_ip": "203.0.113.10",
                    "host": "workstation-01",
                }
            },
            "tags": ["suricata", "c2", "powershell"],
            "confidence": 90,
        },
    )
    assert response.status_code == 201
    return response.json()["id"]
