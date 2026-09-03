from collections.abc import Generator
from threading import RLock
from time import monotonic
from typing import cast

from redis import Redis

from cyberhunter.core.config import get_settings


class InMemoryRedis:
    """Small process-local Redis substitute for the explicit development runtime."""

    def __init__(self) -> None:
        self._values: dict[str, str | int | list[str]] = {}
        self._expires_at: dict[str, float] = {}
        self._lock = RLock()

    def _purge_expired(self, key: str) -> None:
        expires_at = self._expires_at.get(key)
        if expires_at is not None and expires_at <= monotonic():
            self._values.pop(key, None)
            self._expires_at.pop(key, None)

    def get(self, key: str) -> str | None:
        with self._lock:
            self._purge_expired(key)
            value = self._values.get(key)
            return str(value) if value is not None and not isinstance(value, list) else None

    def setex(self, key: str, seconds: int, value: str) -> bool:
        with self._lock:
            self._values[key] = value
            self._expires_at[key] = monotonic() + seconds
        return True

    def incr(self, key: str) -> int:
        with self._lock:
            self._purge_expired(key)
            current = self._values.get(key, 0)
            if isinstance(current, list):
                raise TypeError("Key is not a counter")
            value = int(current) + 1
            self._values[key] = value
            return value

    def expire(self, key: str, seconds: int) -> bool:
        with self._lock:
            if key not in self._values:
                return False
            self._expires_at[key] = monotonic() + seconds
            return True

    def lpush(self, key: str, value: str) -> int:
        with self._lock:
            self._purge_expired(key)
            queue = self._values.setdefault(key, [])
            if not isinstance(queue, list):
                raise TypeError("Key is not a queue")
            queue.insert(0, value)
            return len(queue)

    def ping(self) -> bool:
        return True

    def close(self) -> None:
        return None


memory_redis = InMemoryRedis()


def get_memory_redis() -> Redis:
    return cast(Redis, memory_redis)


def get_redis() -> Generator[Redis, None, None]:
    settings = get_settings()
    if settings.embedded_mode or str(settings.redis_url).startswith("memory://"):
        yield get_memory_redis()
        return
    client = Redis.from_url(str(settings.redis_url), decode_responses=True)
    try:
        yield client
    finally:
        client.close()
