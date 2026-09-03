from fastapi.testclient import TestClient

from cyberhunter.domain.enums import UserRole
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


def test_auth_registration_login_profile_sessions_and_reset(client: TestClient) -> None:
    register = client.post(
        "/api/v1/auth/register",
        json={
            "email": "viewer@example.com",
            "full_name": "Viewer User",
            "password": "StrongPassword123!",
        },
    )
    assert register.status_code == 201
    assert register.json()["role"] == "viewer"

    login = client.post(
        "/api/v1/auth/login",
        data={"username": "viewer@example.com", "password": "StrongPassword123!"},
    )
    assert login.status_code == 200
    body = login.json()
    headers = {"Authorization": f"Bearer {body['access_token']}"}

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200

    profile = client.patch("/api/v1/auth/me", headers=headers, json={"full_name": "Viewer Prime"})
    assert profile.status_code == 200
    assert profile.json()["full_name"] == "Viewer Prime"

    sessions = client.get("/api/v1/auth/sessions", headers=headers)
    assert sessions.status_code == 200
    assert len(sessions.json()) == 1

    refresh = client.post("/api/v1/auth/refresh", json={"refresh_token": body["refresh_token"]})
    assert refresh.status_code == 200

    reset = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "viewer@example.com"},
    )
    assert reset.status_code == 200
    assert reset.json()["reset_token"]

    confirm = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": reset.json()["reset_token"], "new_password": "AnotherPassword123!"},
    )
    assert confirm.status_code == 204

    logout = client.post(
        "/api/v1/auth/logout",
        headers=headers,
        json={"refresh_token": body["refresh_token"]},
    )
    assert logout.status_code in {204, 401}


def test_account_lockout(client: TestClient, db) -> None:
    UserService(db).create_user(
        email="locked@example.com",
        full_name="Locked User",
        password="StrongPassword123!",
        role=UserRole.viewer,
    )
    db.commit()

    for _ in range(5):
        client.post(
            "/api/v1/auth/login",
            data={"username": "locked@example.com", "password": "wrong-password"},
        )

    locked = client.post(
        "/api/v1/auth/login",
        data={"username": "locked@example.com", "password": "StrongPassword123!"},
    )
    assert locked.status_code == 423


def test_admin_can_revoke_session(client: TestClient, db) -> None:
    UserService(db).create_user(
        email="admin@example.com",
        full_name="Admin User",
        password="StrongPassword123!",
        role=UserRole.admin,
    )
    db.commit()
    headers = auth_headers(client, "admin@example.com", "StrongPassword123!")
    sessions = client.get("/api/v1/auth/sessions", headers=headers).json()
    response = client.delete(f"/api/v1/auth/sessions/{sessions[0]['id']}", headers=headers)
    assert response.status_code == 204
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_user_cannot_revoke_another_users_session(client: TestClient, db) -> None:
    service = UserService(db)
    service.create_user(
        email="first@example.com",
        full_name="First User",
        password="StrongPassword123!",
        role=UserRole.viewer,
    )
    service.create_user(
        email="second@example.com",
        full_name="Second User",
        password="StrongPassword123!",
        role=UserRole.viewer,
    )
    db.commit()
    first_headers = auth_headers(client, "first@example.com", "StrongPassword123!")
    second_headers = auth_headers(client, "second@example.com", "StrongPassword123!")
    second_session = client.get("/api/v1/auth/sessions", headers=second_headers).json()[0]

    response = client.delete(
        f"/api/v1/auth/sessions/{second_session['id']}",
        headers=first_headers,
    )

    assert response.status_code == 404
    assert client.get("/api/v1/auth/me", headers=second_headers).status_code == 200
