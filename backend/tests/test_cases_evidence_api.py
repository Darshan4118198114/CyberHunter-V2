from fastapi.testclient import TestClient

from cyberhunter.domain.enums import UserRole
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


def test_case_and_evidence_engine_endpoints(client: TestClient, db) -> None:
    admin = UserService(db).create_user(
        email="admin@example.com",
        full_name="Admin User",
        password="StrongPassword123!",
        role=UserRole.admin,
    )
    assignee = UserService(db).create_user(
        email="analyst@example.com",
        full_name="Analyst User",
        password="StrongPassword123!",
        role=UserRole.analyst,
    )
    db.commit()
    headers = auth_headers(client, "admin@example.com", "StrongPassword123!")

    created_case = client.post(
        "/api/v1/cases",
        headers=headers,
        json={
            "title": "Suspicious PowerShell",
            "description": "Encoded PowerShell activity observed on endpoint.",
            "severity": "high",
        },
    )
    assert created_case.status_code == 201
    case_id = created_case.json()["id"]

    assert client.get("/api/v1/cases", headers=headers).status_code == 200
    assert client.get(f"/api/v1/cases/{case_id}", headers=headers).status_code == 200

    updated = client.patch(
        f"/api/v1/cases/{case_id}",
        headers=headers,
        json={"status": "investigating"},
    )
    assert updated.status_code == 200

    assigned = client.post(
        f"/api/v1/cases/{case_id}/assign",
        headers=headers,
        json={"assigned_to_id": str(assignee.id)},
    )
    assert assigned.status_code == 200

    evidence_one = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        json={
            "kind": "indicator",
            "source": "edr",
            "summary": "Encoded command line",
            "content": {"process": "powershell.exe"},
            "metadata": {"host": "workstation-10"},
            "tags": ["powershell", "endpoint"],
            "confidence": 90,
        },
    )
    assert evidence_one.status_code == 201
    evidence_id = evidence_one.json()["id"]

    evidence_two = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        json={
            "kind": "log",
            "source": "windows-event-log",
            "summary": "Script block logging hit",
            "content": {"event_id": 4104},
            "metadata": {},
            "tags": ["powershell"],
            "confidence": 85,
        },
    )
    assert evidence_two.status_code == 201

    search = client.get("/api/v1/evidence?query=PowerShell", headers=headers)
    assert search.status_code == 200
    assert len(search.json()) >= 1

    detail = client.get(f"/api/v1/evidence/{evidence_id}", headers=headers)
    assert detail.status_code == 200

    version = client.post(
        f"/api/v1/evidence/{evidence_id}/versions",
        headers=headers,
        json={
            "kind": "indicator",
            "source": "edr",
            "summary": "Encoded command line confirmed",
            "content": {"process": "powershell.exe", "encoded": True},
            "metadata": {},
            "tags": ["powershell", "confirmed"],
            "confidence": 95,
            "change_summary": "Confirmed by analyst review.",
        },
    )
    assert version.status_code == 201

    relationship = client.post(
        f"/api/v1/evidence/{version.json()['id']}/relationships",
        headers=headers,
        json={
            "target_evidence_id": evidence_two.json()["id"],
            "relationship_type": "supports",
            "rationale": "The script block log supports the process observation.",
        },
    )
    assert relationship.status_code == 201

    observation = client.post(
        f"/api/v1/cases/{case_id}/observations",
        headers=headers,
        json={
            "evidence_id": version.json()["id"],
            "observation_type": "behavior",
            "value": "Encoded execution from user context.",
            "source": "analyst",
            "observed_at": "2026-07-11T00:00:00Z",
            "metadata": {},
        },
    )
    assert observation.status_code == 201

    investigation = client.post(
        f"/api/v1/cases/{case_id}/investigations",
        headers=headers,
        json={
            "title": "Determine lateral movement",
            "hypothesis": "The endpoint activity may be part of a lateral movement chain.",
            "lead_id": str(admin.id),
            "findings": {},
        },
    )
    assert investigation.status_code == 201

    investigation_update = client.patch(
        f"/api/v1/cases/investigations/{investigation.json()['id']}",
        headers=headers,
        json={"status": "completed", "findings": {"result": "contained"}},
    )
    assert investigation_update.status_code == 200

    timeline = client.get(f"/api/v1/cases/{case_id}/timeline", headers=headers)
    assert timeline.status_code == 200

    closed = client.post(
        f"/api/v1/cases/{case_id}/close",
        headers=headers,
        json={"summary": "Case closed after evidence review and containment."},
    )
    assert closed.status_code == 200
    assert closed.json()["status"] == "closed"
