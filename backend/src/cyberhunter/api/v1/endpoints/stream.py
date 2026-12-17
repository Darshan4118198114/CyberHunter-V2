"""Real-time SSE and WebSocket endpoints for live SOC monitoring."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, settings_dependency
from cyberhunter.core.config import Settings
from cyberhunter.core.realtime import event_bus
from cyberhunter.core.security import decode_access_token
from cyberhunter.infrastructure.database import SessionLocal
from cyberhunter.infrastructure.models import RefreshSession, TelemetrySourceHealth, User

router = APIRouter()


@router.get(
    "/status",
    summary="Get real-time streaming and pipeline status",
    description="Returns real-time event bus stats, active subscribers, last ingestion timestamp, and source health.",
)
def stream_status(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> dict:
    sources = list(db.query(TelemetrySourceHealth).all())
    return {
        "connected": True,
        "bus": event_bus.stats(),
        "recent_events": event_bus.recent_events(15),
        "sources": [
            {
                "source_name": s.source_name,
                "status": s.status,
                "last_ingestion_at": s.last_ingestion_at.isoformat() if s.last_ingestion_at else None,
                "last_latency_ms": s.last_latency_ms,
                "events_ingested": s.events_ingested,
                "error_count": s.error_count,
                "last_error": s.last_error,
            }
            for s in sources
        ],
    }


@router.get(
    "/events",
    summary="Subscribe to real-time SOC event stream (SSE)",
    description="Server-Sent Events stream delivering security events, incidents, IOC enrichments, and heartbeats.",
)
async def stream_sse(
    _: User = Depends(current_user),
) -> StreamingResponse:
    loop = asyncio.get_running_loop()
    queue = event_bus.subscribe(loop)

    async def event_generator():
        try:
            # Immediate connection established event with current stats
            stats = event_bus.stats()
            yield (
                "event: connected\n"
                f"data: {{\"timestamp\":\"{datetime.now(UTC).isoformat()}\","
                f"\"last_ingestion_at\":{('\"' + stats['last_ingestion_at'] + '\"') if stats['last_ingestion_at'] else 'null'},"
                f"\"last_latency_ms\":{stats['last_latency_ms'] if stats['last_latency_ms'] is not None else 'null'}}}\n\n"
            )
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg.to_sse()
                except TimeoutError:
                    stats = event_bus.stats()
                    yield (
                        "event: heartbeat\n"
                        f"data: {{\"timestamp\":\"{datetime.now(UTC).isoformat()}\","
                        f"\"active_subscribers\":{stats['active_subscribers']},"
                        f"\"published_events\":{stats['published_events']}}}\n\n"
                    )
        finally:
            event_bus.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.websocket("/ws")
async def stream_websocket(
    websocket: WebSocket,
    token: str | None = Query(default=None),
    settings: Settings = Depends(settings_dependency),
) -> None:
    """Authenticated WebSocket channel for real-time SOC event streaming."""
    auth_header = websocket.headers.get("authorization", "")
    bearer_token = auth_header.removeprefix("Bearer ").strip() if auth_header.startswith("Bearer ") else None
    effective_token = bearer_token or token
    if not effective_token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    try:
        claims = decode_access_token(settings, effective_token)
        user_id = UUID(claims["sub"])
        session_id = UUID(claims["sid"])
        with SessionLocal() as db:
            user = db.get(User, user_id)
            session = db.get(RefreshSession, session_id)
            if (
                user is None
                or not user.is_active
                or session is None
                or session.revoked_at is not None
            ):
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return
    except Exception:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    loop = asyncio.get_running_loop()
    queue = event_bus.subscribe(loop)
    try:
        await websocket.send_json({"event_type": "connected", "stats": event_bus.stats()})
        while True:
            try:
                msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                await websocket.send_text(msg.to_json())
            except TimeoutError:
                await websocket.send_json({"event_type": "heartbeat", "stats": event_bus.stats()})
    except WebSocketDisconnect:
        pass
    finally:
        event_bus.unsubscribe(queue)
