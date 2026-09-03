from fastapi.testclient import TestClient

from cyberhunter.api.v1.endpoints.graph import get_neo4j_driver
from cyberhunter.domain.enums import UserRole
from cyberhunter.main import app
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


class FakeTx:
    def run(self, *args, **kwargs):
        return []


class FakeSession:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return None

    def run(self, *args, **kwargs):
        return []

    def execute_write(self, fn, *args, **kwargs):
        return fn(FakeTx(), *args, **kwargs)


class FakeDriver:
    def session(self):
        return FakeSession()

    def close(self):
        return None


def override_neo4j():
    yield FakeDriver()


def test_graph_and_intelligence_endpoints(client: TestClient, db) -> None:
    app.dependency_overrides[get_neo4j_driver] = override_neo4j
    UserService(db).create_user(
        email="hunter@example.com",
        full_name="Threat Hunter",
        password="StrongPassword123!",
        role=UserRole.threat_hunter,
    )
    db.commit()
    headers = auth_headers(client, "hunter@example.com", "StrongPassword123!")

    case_response = client.post(
        "/api/v1/cases",
        headers=headers,
        json={
            "title": "Graph IOC Case",
            "description": "Case containing domain malware.example and IP 10.1.2.3.",
            "severity": "high",
        },
    )
    assert case_response.status_code == 201
    case_id = case_response.json()["id"]

    evidence_response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        json={
            "kind": "network_event",
            "source": "suricata",
            "summary": "Connection to malware.example from 10.1.2.3",
            "content": {"domain": "malware.example", "src_ip": "10.1.2.3"},
            "metadata": {"observables": {"domain": "malware.example", "src_ip": "10.1.2.3"}},
            "tags": ["suricata", "c2"],
            "confidence": 90,
        },
    )
    assert evidence_response.status_code == 201

    sync = client.post(f"/api/v1/graph/sync/cases/{case_id}", headers=headers)
    assert sync.status_code == 200

    campaigns = client.get("/api/v1/graph/campaigns", headers=headers)
    assert campaigns.status_code == 200

    extracted = client.post(f"/api/v1/intelligence/extract/cases/{case_id}", headers=headers)
    assert extracted.status_code == 200
    assert extracted.json()["extracted_iocs"]

    iocs = client.get("/api/v1/intelligence/iocs?query=malware", headers=headers)
    assert iocs.status_code == 200
    assert any(item["ioc_type"] == "domain" for item in iocs.json())

    plugins = client.get("/api/v1/intelligence/plugins", headers=headers)
    assert plugins.status_code == 200

    matrix = client.get("/api/v1/intelligence/mitre/matrix", headers=headers)
    assert matrix.status_code == 200

    assets = client.get("/api/v1/intelligence/assets", headers=headers)
    assert assets.status_code == 200
    app.dependency_overrides.pop(get_neo4j_driver, None)
