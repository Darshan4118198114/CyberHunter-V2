from fastapi import Request, status
from redis import Redis

from cyberhunter.core.config import Settings
from cyberhunter.core.errors import DomainError


class RateLimiter:
    def __init__(self, redis_client: Redis, settings: Settings):
        self.redis = redis_client
        self.settings = settings

    def check(self, request: Request, bucket: str) -> None:
        client_ip = request.client.host if request.client else "unknown"
        key = f"rate-limit:{bucket}:{client_ip}"
        count = self.redis.incr(key)
        if count == 1:
            self.redis.expire(key, self.settings.rate_limit_window_seconds)
        if count > self.settings.rate_limit_requests:
            raise DomainError(
                "Rate limit exceeded",
                "Too many requests. Wait before retrying this operation.",
                status.HTTP_429_TOO_MANY_REQUESTS,
            )
