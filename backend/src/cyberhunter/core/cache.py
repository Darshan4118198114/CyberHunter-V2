import json
from collections.abc import Callable
from typing import TypeVar

from redis import Redis

T = TypeVar("T")


class Cache:
    def __init__(self, redis_client: Redis, ttl_seconds: int):
        self.redis = redis_client
        self.ttl_seconds = ttl_seconds

    def get_json(self, key: str) -> dict | list | None:
        try:
            value = self.redis.get(key)
            if value is None:
                return None
            if isinstance(value, bytes):
                value = value.decode("utf-8")
            return json.loads(value)
        except Exception:
            return None

    def set_json(self, key: str, value: dict | list, ttl_seconds: int | None = None) -> None:
        try:
            self.redis.setex(
                key,
                ttl_seconds or self.ttl_seconds,
                json.dumps(value, default=str),
            )
        except Exception:
            return None

    def remember_json(
        self,
        key: str,
        loader: Callable[[], dict | list],
        ttl_seconds: int | None = None,
    ) -> dict | list:
        cached = self.get_json(key)
        if cached is not None:
            return cached
        value = loader()
        self.set_json(key, value, ttl_seconds)
        return value


def cache_key(*parts: object) -> str:
    cleaned = [str(part).replace(" ", "_").replace(":", "_") for part in parts]
    return "cyberhunter:" + ":".join(cleaned)
