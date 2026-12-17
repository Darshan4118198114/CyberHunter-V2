"""Real-time event bus for SSE and WebSocket SOC telemetry streaming."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class RealtimeMessage:
    event_type: str
    payload: dict[str, Any]
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_sse(self) -> str:
        data = json.dumps(
            {
                "event_type": self.event_type,
                "timestamp": self.timestamp,
                "payload": self.payload,
            },
            default=str,
        )
        return f"event: {self.event_type}\ndata: {data}\n\n"

    def to_json(self) -> str:
        return json.dumps(
            {
                "event_type": self.event_type,
                "timestamp": self.timestamp,
                "payload": self.payload,
            },
            default=str,
        )


class RealtimeEventBus:
    """Thread-safe pub/sub bus bridging sync FastAPI services and async SSE/WS streams."""

    def __init__(self, history_size: int = 100) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[RealtimeMessage]]] = []
        self._recent: deque[RealtimeMessage] = deque(maxlen=history_size)
        self._last_ingestion_at: str | None = None
        self._last_latency_ms: float | None = None
        self._published_count: int = 0

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue[RealtimeMessage]:
        queue: asyncio.Queue[RealtimeMessage] = asyncio.Queue(maxsize=256)
        with self._lock:
            self._subscribers.append((loop, queue))
        return queue

    def unsubscribe(self, queue: asyncio.Queue[RealtimeMessage]) -> None:
        with self._lock:
            self._subscribers = [
                (loop, sub_q) for loop, sub_q in self._subscribers if sub_q is not queue
            ]

    def publish(self, event_type: str, payload: dict[str, Any]) -> RealtimeMessage:
        message = RealtimeMessage(event_type=event_type, payload=payload)
        with self._lock:
            self._recent.append(message)
            self._published_count += 1
            if event_type in {"ingestion.completed", "security_event.detected"}:
                self._last_ingestion_at = message.timestamp
            if "latency_ms" in payload and isinstance(payload["latency_ms"], (int, float)):
                self._last_latency_ms = float(payload["latency_ms"])
            subscribers = list(self._subscribers)

        for loop, queue in subscribers:
            if loop.is_closed():
                self.unsubscribe(queue)
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue_drop_oldest, queue, message)
            except RuntimeError:
                self.unsubscribe(queue)
        return message

    @staticmethod
    def _enqueue_drop_oldest(
        queue: asyncio.Queue[RealtimeMessage], message: RealtimeMessage
    ) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:
            pass

    def recent_events(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._recent)[-limit:]
        return [
            {
                "event_type": item.event_type,
                "timestamp": item.timestamp,
                "payload": item.payload,
            }
            for item in items
        ]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_subscribers": len(self._subscribers),
                "published_events": self._published_count,
                "last_ingestion_at": self._last_ingestion_at,
                "last_latency_ms": self._last_latency_ms,
                "server_time": datetime.now(UTC).isoformat(),
                "monotonic_ms": round(time.monotonic() * 1000, 2),
            }


event_bus = RealtimeEventBus()
