import threading
import time
from collections import defaultdict


class MetricsRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, str, int], int] = defaultdict(int)
        self._durations: dict[tuple[str, str], list[float]] = defaultdict(list)
        self._started_at = time.time()

    def record_request(self, method: str, path: str, status_code: int, duration_ms: float) -> None:
        route = self._normalize_path(path)
        key = (method, route, status_code)
        duration_key = (method, route)
        with self._lock:
            self._requests[key] += 1
            self._durations[duration_key].append(duration_ms)
            if len(self._durations[duration_key]) > 500:
                self._durations[duration_key] = self._durations[duration_key][-500:]

    def prometheus(self) -> str:
        lines = [
            "# HELP cyberhunter_uptime_seconds API process uptime.",
            "# TYPE cyberhunter_uptime_seconds gauge",
            f"cyberhunter_uptime_seconds {round(time.time() - self._started_at, 3)}",
            "# HELP cyberhunter_http_requests_total HTTP requests by method, route, status.",
            "# TYPE cyberhunter_http_requests_total counter",
        ]
        with self._lock:
            for (method, route, status_code), count in sorted(self._requests.items()):
                lines.append(
                    "cyberhunter_http_requests_total"
                    f'{{method="{method}",route="{route}",status="{status_code}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP cyberhunter_http_request_duration_ms_avg Average request duration.",
                    "# TYPE cyberhunter_http_request_duration_ms_avg gauge",
                ]
            )
            for (method, route), values in sorted(self._durations.items()):
                avg = round(sum(values) / len(values), 3) if values else 0
                lines.append(
                    "cyberhunter_http_request_duration_ms_avg"
                    f'{{method="{method}",route="{route}"}} {avg}'
                )
        return "\n".join(lines) + "\n"

    def _normalize_path(self, path: str) -> str:
        parts = []
        for part in path.strip("/").split("/"):
            if len(part) >= 32 and "-" in part:
                parts.append("{uuid}")
            else:
                parts.append(part)
        return "/" + "/".join(parts)


metrics_registry = MetricsRegistry()
