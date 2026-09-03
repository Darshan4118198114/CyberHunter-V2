from typing import Any

from cyberhunter.domain.enums import TelemetryFormat, TelemetrySource
from cyberhunter.ingestion.contracts import (
    NormalizedTelemetry,
    RawTelemetryRecord,
    TelemetryParser,
    coerce_timestamp,
    first_present,
    parse_csv_records,
    parse_json_records,
)


class GenericJsonParser(TelemetryParser):
    name = "generic-json"
    source_type = TelemetrySource.generic_json
    supported_formats = {TelemetryFormat.json, TelemetryFormat.jsonl}
    description = "Parses generic JSON objects, arrays, and JSON lines."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        event_type = str(
            first_present(payload, "event_type", "type", "event.action") or "json_event"
        )
        source = str(first_present(payload, "source", "host", "hostname", "agent.name") or "json")
        summary = str(first_present(payload, "message", "summary", "event.original") or event_type)
        timestamp = coerce_timestamp(first_present(payload, "timestamp", "@timestamp", "time"))
        return normalized(payload, event_type, source, summary, timestamp, ["json"])


class GenericCsvParser(TelemetryParser):
    name = "generic-csv"
    source_type = TelemetrySource.generic_csv
    supported_formats = {TelemetryFormat.csv}
    description = "Parses generic CSV telemetry with headers."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        return parse_csv_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        event_type = str(first_present(payload, "event_type", "type", "EventID") or "csv_event")
        source = str(first_present(payload, "source", "host", "Computer") or "csv")
        summary = str(first_present(payload, "message", "Message", "summary") or event_type)
        timestamp = coerce_timestamp(first_present(payload, "timestamp", "TimeCreated", "time"))
        return normalized(payload, event_type, source, summary, timestamp, ["csv"])


def normalized(
    payload: dict[str, Any],
    event_type: str,
    source: str,
    summary: str,
    timestamp,
    tags: list[str],
) -> NormalizedTelemetry:
    observables: dict[str, str] = {
        key: str(payload[key])
        for key in ("src_ip", "dest_ip", "SourceIp", "DestinationIp", "host", "Computer")
        if key in payload and payload[key]
    }
    return NormalizedTelemetry(
        event_type=event_type,
        timestamp=timestamp,
        source=source,
        summary=summary[:300],
        raw=payload,
        metadata={"parser": "generic", "lineage": "upload"},
        tags=tags,
        confidence=60,
        observables=observables,
    )
