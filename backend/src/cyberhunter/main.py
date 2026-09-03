import hashlib
import logging
import re
import secrets
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from redis import Redis

from cyberhunter.api.v1.router import api_router
from cyberhunter.core.config import get_settings
from cyberhunter.core.errors import install_exception_handlers
from cyberhunter.core.logging import configure_logging
from cyberhunter.core.metrics import metrics_registry
from cyberhunter.infrastructure.database import SessionLocal, engine
from cyberhunter.infrastructure.models import Base
from cyberhunter.infrastructure.redis import get_memory_redis
from cyberhunter.services.bootstrap import ensure_initial_admin

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger(__name__)
global_rate_limit_redis: Redis | None = None
global_rate_limit_disabled_until = 0.0


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if settings.embedded_mode:
        Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        ensure_initial_admin(db, settings)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Evidence-centric investigation and AI-assisted threat hunting platform.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
)

install_exception_handlers(app)


@app.middleware("http")
async def request_context_middleware(request: Request, call_next) -> Response:
    supplied_request_id = request.headers.get("X-Request-ID", "")
    request_id = (
        supplied_request_id
        if re.fullmatch(r"[A-Za-z0-9._-]{1,80}", supplied_request_id)
        else str(uuid.uuid4())
    )
    request.state.request_id = request_id
    start = time.perf_counter()
    limited = _global_rate_limit_exceeded(request)
    if limited:
        response = Response(
            content='{"title":"Too Many Requests","status":429,'
            '"detail":"API rate limit exceeded."}',
            status_code=429,
            media_type="application/problem+json",
        )
    else:
        response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    response.headers["X-Request-ID"] = request_id
    _set_security_headers(response)
    if settings.metrics_enabled:
        metrics_registry.record_request(
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
        )
    logger.info(
        "request_completed",
        extra={
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response


app.include_router(api_router)


@app.get("/metrics", include_in_schema=False)
def metrics(request: Request) -> Response:
    if not settings.metrics_enabled:
        return Response(status_code=404)
    configured_token = settings.metrics_bearer_token
    if configured_token is not None:
        supplied = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if not secrets.compare_digest(supplied, configured_token.get_secret_value()):
            return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    return Response(content=metrics_registry.prometheus(), media_type="text/plain")


def _set_security_headers(response: Response) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if settings.is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers.setdefault("Cache-Control", "no-store")


def _global_rate_limit_exceeded(request: Request) -> bool:
    global global_rate_limit_disabled_until
    if not request.url.path.startswith("/api/v1") or request.url.path.startswith("/api/v1/health"):
        return False
    if time.time() < global_rate_limit_disabled_until:
        return False
    try:
        redis_client = _global_redis()
        client_ip = request.client.host if request.client else "unknown"
        authorization = request.headers.get("Authorization", "")
        identity = client_ip
        if authorization:
            token_fingerprint = hashlib.sha256(authorization.encode("utf-8")).hexdigest()[:20]
            identity = f"{client_ip}:{token_fingerprint}"
        window = int(time.time() // settings.global_rate_limit_window_seconds)
        key = f"global-rate-limit:{identity}:{window}"
        count = redis_client.incr(key)
        if count == 1:
            redis_client.expire(key, settings.global_rate_limit_window_seconds)
        return int(count) > settings.global_rate_limit_requests
    except Exception:
        global_rate_limit_disabled_until = time.time() + 30
        logger.warning("global_rate_limit_unavailable")
        return False


def _global_redis() -> Redis:
    global global_rate_limit_redis
    if settings.embedded_mode:
        return get_memory_redis()
    if global_rate_limit_redis is None:
        global_rate_limit_redis = Redis.from_url(
            str(settings.redis_url),
            decode_responses=True,
            socket_connect_timeout=0.05,
            socket_timeout=0.05,
        )
    return global_rate_limit_redis
