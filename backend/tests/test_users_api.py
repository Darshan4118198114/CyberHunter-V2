from fastapi.testclient import TestClient

from cyberhunter.domain.enums import UserRole
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


def test_admin_user_management_endpoints(client: TestClient, db) -> None:
    UserService(db).create_user(
        email="admin@example.com",
        full_name="Admin User",
        password="StrongPassword123!",
        role=UserRole.admin,
    )
    db.commit()
    headers = auth_headers(client, "admin@example.com", "StrongPassword123!")

    created = client.post(
        "/api/v1/users",
        headers=headers,
        json={
            "email": "hunter@example.com",
            "full_name": "Hunter User",
            "password": "StrongPassword123!",
            "role": "threat_hunter",
        },
    )
    assert created.status_code == 201
    user_id = created.json()["id"]

    listed = client.get("/api/v1/users", headers=headers)
    assert listed.status_code == 200
    assert any(user["id"] == user_id for user in listed.json())

    updated = client.patch(
        f"/api/v1/users/{user_id}",
        headers=headers,
        json={"role": "analyst", "is_active": True},
    )
    assert updated.status_code == 200
    assert updated.json()["role"] == "analyst"

    unlocked = client.post(f"/api/v1/users/{user_id}/unlock", headers=headers)
    assert unlocked.status_code == 200

    deleted = client.delete(f"/api/v1/users/{user_id}", headers=headers)
    assert deleted.status_code == 204
