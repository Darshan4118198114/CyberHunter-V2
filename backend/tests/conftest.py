from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from cyberhunter.api.deps import db_dependency, settings_dependency
from cyberhunter.core.config import Settings
from cyberhunter.infrastructure.models import Base
from cyberhunter.infrastructure.redis import get_redis
from cyberhunter.main import app


class FakeRedis:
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


@pytest.fixture()
def db() -> Generator[Session, None, None]:
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    testing_session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = testing_session()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def settings() -> Settings:
    return Settings(
        database_url="postgresql+psycopg://cyberhunter:test@postgres:5432/test",
        redis_url="redis://redis:6379/0",
        jwt_secret_key="test-secret-key-that-is-long-enough-for-cyberhunter",
        cors_origins=[],
    )


@pytest.fixture()
def client(db: Session, settings: Settings, monkeypatch) -> Generator[TestClient, None, None]:
    def override_db() -> Generator[Session, None, None]:
        yield db

    def override_redis() -> Generator[FakeRedis, None, None]:
        yield FakeRedis()

    class SessionContext:
        def __enter__(self):
            return db
        def __exit__(self, *args):
            pass

    monkeypatch.setattr("cyberhunter.main.SessionLocal", lambda: SessionContext())
    monkeypatch.setattr("cyberhunter.main.settings", settings)
    app.dependency_overrides[db_dependency] = override_db
    app.dependency_overrides[get_redis] = override_redis
    app.dependency_overrides[settings_dependency] = lambda: settings
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()



def auth_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login",
        data={"username": email, "password": password},
    )
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}
