import csv
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from io import StringIO
from typing import Any

from cyberhunter.core.errors import DomainError
from cyberhunter.domain.enums import TelemetryFormat, TelemetrySource


@dataclass(frozen=True)
class RawTelemetryRecord:
    line_number: int
    payload: dict[str, Any]


@dataclass(frozen=True)
class NormalizedTelemetry:
    event_type: str
    timestamp: datetime | None
    source: str
    summary: str
    raw: dict[str, Any]
    metadata: dict[str, Any]
    tags: list[str]
    confidence: int
    observables: dict[str, str]


class TelemetryParser(ABC):
    name: str
    source_type: TelemetrySource
    supported_formats: set[TelemetryFormat]
    description: str

    def validate(self, content: bytes, file_format: TelemetryFormat) -> None:
        if file_format not in self.supported_formats:
            raise DomainError(
                "Unsupported telemetry format",
                f"{self.name} does not support {file_format.value}.",
            )
        if not content:
            raise DomainError("Empty upload", "The uploaded telemetry file is empty.")

    @abstractmethod
    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        raise NotImplementedError

    @abstractmethod
    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        raise NotImplementedError


def decode_text(content: bytes) -> str:
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise DomainError("Invalid encoding", "Telemetry uploads must be UTF-8 encoded.") from exc


def parse_json_records(content: bytes) -> list[RawTelemetryRecord]:
    text = decode_text(content).strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return [
                RawTelemetryRecord(line_number=index + 1, payload=item)
                for index, item in enumerate(parsed)
                if isinstance(item, dict)
            ]
        if isinstance(parsed, dict):
            return [RawTelemetryRecord(line_number=1, payload=parsed)]
    except json.JSONDecodeError:
        records: list[RawTelemetryRecord] = []
        for index, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise DomainError("Invalid JSON", f"Invalid JSON on line {index}.") from exc
            if isinstance(item, dict):
                records.append(RawTelemetryRecord(line_number=index, payload=item))
        return records
    raise DomainError("Invalid JSON", "Telemetry JSON must be an object, array, or JSON lines.")


def parse_csv_records(content: bytes) -> list[RawTelemetryRecord]:
    text = decode_text(content)
    reader = csv.DictReader(StringIO(text))
    return [
        RawTelemetryRecord(line_number=index + 2, payload=dict(row))
        for index, row in enumerate(reader)
    ]


def coerce_timestamp(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str):
        candidate = value.strip().replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(candidate)
        except ValueError:
            return None
    return None


def first_present(payload: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in payload and payload[key] not in (None, ""):
            return payload[key]
    return None
