from __future__ import annotations

import json
import sys
from collections.abc import Generator
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend" / "src"))

from cyberhunter.api.deps import db_dependency, settings_dependency  # noqa: E402
from cyberhunter.core.config import Settings  # noqa: E402
from cyberhunter.domain.enums import UserRole  # noqa: E402
from cyberhunter.infrastructure.models import Base  # noqa: E402
from cyberhunter.infrastructure.redis import get_redis  # noqa: E402
from cyberhunter.main import app  # noqa: E402
from cyberhunter.services.user_service import UserService  # noqa: E402


class DemoRedis:
    def __init__(self) -> None:
        self.values: dict[str, int | str] = {}

    def get(self, key: str) -> str | None:
        value = self.values.get(key)
        return str(value) if value is not None else None

    def setex(self, key: str, seconds: int, value: str) -> bool:
        self.values[key] = value
        return True

    def incr(self, key: str) -> int:
        self.values[key] = int(self.values.get(key, 0)) + 1
        return int(self.values[key])

    def expire(self, key: str, seconds: int) -> bool:
        return True

    def lpush(self, key: str, value: str) -> int:
        self.values[f"{key}:{value}"] = 1
        return 1

    def ping(self) -> bool:
        return True

    def close(self) -> None:
        return None


def print_section(title: str) -> None:
    print(f"\n=== {title} ===")


def print_json(label: str, value: Any) -> None:
    print(f"{label}:")
    print(json.dumps(value, indent=2, default=str))


def assert_success(response, label: str) -> dict[str, Any] | list[Any]:
    if response.status_code >= 400:
        raise RuntimeError(f"{label} failed: {response.status_code} {response.text}")
    return response.json()


def main() -> None:
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    db = session_factory()
    settings = Settings(
        database_url="sqlite+pysqlite://",
        redis_url="redis://demo-redis:6379/0",
        jwt_secret_key="demo-secret-key-that-is-long-enough-for-cyberhunter",
        cors_origins=[],
    )

    def override_db() -> Generator[Session, None, None]:
        yield db

    def override_redis() -> Generator[DemoRedis, None, None]:
        yield DemoRedis()

    app.dependency_overrides[db_dependency] = override_db
    app.dependency_overrides[get_redis] = override_redis
    app.dependency_overrides[settings_dependency] = lambda: settings

    try:
        UserService(db).create_user(
            email="hunter@example.com",
            full_name="Threat Hunter",
            password="StrongPassword123!",
            role=UserRole.threat_hunter,
        )
        db.commit()

        with TestClient(app) as client:
            print_section("1. Health Check")
            health = assert_success(client.get("/api/v1/health/live"), "health")
            print_json("API live response", health)

            print_section("2. JWT Login")
            login = assert_success(
                client.post(
                    "/api/v1/auth/login",
                    data={"username": "hunter@example.com", "password": "StrongPassword123!"},
                ),
                "login",
            )
            headers = {"Authorization": f"Bearer {login['access_token']}"}
            print_json(
                "Authenticated session",
                {
                    "token_type": login["token_type"],
                    "access_token_preview": f"{login['access_token'][:18]}...",
                    "refresh_token_preview": f"{login['refresh_token'][:18]}...",
                },
            )

            print_section("3. Plugin Discovery")
            plugins = assert_success(client.get("/api/v1/ingestion/plugins", headers=headers), "plugins")
            print_json(
                "Ingestion plugins",
                [
                    {"source_type": plugin["source_type"], "formats": plugin["supported_formats"]}
                    for plugin in plugins
                ],
            )

            print_section("4. Telemetry Upload -> Normalize -> Evidence")
            sample_path = ROOT / "samples" / "telemetry" / "sysmon-powershell.jsonl"
            payload = sample_path.read_text(encoding="utf-8")
            upload = assert_success(
                client.post(
                    "/api/v1/ingestion/upload",
                    headers=headers,
                    data={"source_type": "sysmon", "file_format": "jsonl", "process_now": "true"},
                    files={"file": ("sysmon-powershell.jsonl", payload, "application/json")},
                ),
                "telemetry upload",
            )
            print_json(
                "Upload result",
                {
                    "status": upload["status"],
                    "accepted_records": upload["accepted_records"],
                    "rejected_records": upload["rejected_records"],
                    "case_id": upload["case_id"],
                },
            )

            case_id = upload["case_id"]
            evidence = assert_success(
                client.get("/api/v1/evidence?query=PowerShell", headers=headers),
                "evidence search",
            )
            print_json(
                "Evidence search result",
                [
                    {
                        "id": item["id"],
                        "summary": item["summary"],
                        "source": item["source"],
                        "confidence": item["confidence"],
                        "tags": item["tags"],
                    }
                    for item in evidence
                ],
            )

            print_section("5. Detection -> Observations -> Investigation")
            detection = assert_success(
                client.post("/api/v1/detection/run", headers=headers, json={"case_id": case_id}),
                "detection run",
            )
            print_json(
                "Detection result",
                {
                    "observations": len(detection["observations"]),
                    "investigation_title": detection["investigation"]["title"],
                    "supporting_evidence_ids": detection["investigation"]["findings"][
                        "supporting_evidence_ids"
                    ],
                },
            )

            risk = assert_success(
                client.get(f"/api/v1/detection/cases/{case_id}/risk", headers=headers),
                "risk score",
            )
            print_json("Explainable risk score", risk)

            timeline = assert_success(
                client.get(f"/api/v1/detection/cases/{case_id}/timeline", headers=headers),
                "timeline",
            )
            print_json(
                "Timeline preview",
                [
                    {
                        "timestamp": item.get("timestamp") or item.get("occurred_at"),
                        "event_type": item.get("event_type") or item.get("item_type"),
                        "summary": item.get("summary") or item.get("title"),
                    }
                    for item in timeline
                ],
            )

            print_section("6. AI Investigation Assistant")
            summary = assert_success(
                client.get(f"/api/v1/assistant/cases/{case_id}/summary", headers=headers),
                "assistant summary",
            )
            print_json(
                "Summary with citations",
                {
                    "executive_summary": summary["executive_summary"],
                    "risk_level": summary["risk_level"],
                    "key_observations": summary["key_observations"],
                    "supporting_evidence": summary["supporting_evidence"],
                },
            )

            recommendations = assert_success(
                client.get(f"/api/v1/assistant/cases/{case_id}/recommendations", headers=headers),
                "assistant recommendations",
            )
            print_json("Defensive recommendations", recommendations)

            print_section("7. Analyst UI Mapping")
            print(
                "In the React console this flow maps to: Login -> Case Dashboard -> "
                "Evidence Explorer -> Investigation Workspace -> Timeline -> Assistant Report."
            )
            print("When Docker Desktop can start, the same API runs at http://localhost:8000")
            print("and the browser UI runs at http://localhost:8080.")
    finally:
        app.dependency_overrides.clear()
        db.close()
        Base.metadata.drop_all(bind=engine)


if __name__ == "__main__":
    main()
