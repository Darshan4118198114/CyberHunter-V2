from cyberhunter.domain.enums import TelemetryFormat, TelemetrySource
from cyberhunter.ingestion.contracts import (
    NormalizedTelemetry,
    RawTelemetryRecord,
    TelemetryParser,
    coerce_timestamp,
    decode_text,
    first_present,
    parse_csv_records,
    parse_json_records,
)


class SysmonParser(TelemetryParser):
    name = "sysmon"
    source_type = TelemetrySource.sysmon
    supported_formats = {TelemetryFormat.json, TelemetryFormat.jsonl, TelemetryFormat.csv}
    description = "Parses Sysmon JSON/CSV exports."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        if file_format == TelemetryFormat.csv:
            return parse_csv_records(content)
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        event_id = str(first_present(payload, "EventID", "EventId", "event_id") or "unknown")
        image = first_present(payload, "Image", "ProcessName", "process.executable")
        command = first_present(payload, "CommandLine", "process.command_line")
        source = str(first_present(payload, "Computer", "Hostname", "host.name") or "sysmon")
        summary = f"Sysmon event {event_id}"
        if image:
            summary = f"{summary}: {image}"
        timestamp = coerce_timestamp(first_present(payload, "UtcTime", "TimeCreated", "@timestamp"))
        tags = ["sysmon", f"event-{event_id}"]
        if command:
            tags.append("process")
        return NormalizedTelemetry(
            event_type=f"sysmon_{event_id}",
            timestamp=timestamp,
            source=source,
            summary=summary[:300],
            raw=payload,
            metadata={"event_id": event_id, "command_line": command},
            tags=tags,
            confidence=85,
            observables={
                "host": source,
                "process": str(image or ""),
                "command_line": str(command or ""),
            },
        )


class SuricataParser(TelemetryParser):
    name = "suricata-eve"
    source_type = TelemetrySource.suricata
    supported_formats = {TelemetryFormat.json, TelemetryFormat.jsonl}
    description = "Parses Suricata EVE JSON telemetry."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        raw_alert = payload.get("alert")
        alert: dict = raw_alert if isinstance(raw_alert, dict) else {}
        signature = str(alert.get("signature") or payload.get("event_type") or "suricata_event")
        src_ip = str(payload.get("src_ip") or "")
        dest_ip = str(payload.get("dest_ip") or "")
        timestamp = coerce_timestamp(payload.get("timestamp"))
        return NormalizedTelemetry(
            event_type=str(payload.get("event_type") or "suricata_event"),
            timestamp=timestamp,
            source=f"{src_ip}->{dest_ip}" if src_ip or dest_ip else "suricata",
            summary=f"Suricata {signature}"[:300],
            raw=payload,
            metadata={"signature": signature, "category": alert.get("category")},
            tags=["suricata", str(payload.get("event_type") or "event")],
            confidence=90 if alert else 75,
            observables={"src_ip": src_ip, "dest_ip": dest_ip},
        )


class WindowsEventLogParser(TelemetryParser):
    name = "windows-event-log"
    source_type = TelemetrySource.windows_event_log
    supported_formats = {TelemetryFormat.json, TelemetryFormat.jsonl, TelemetryFormat.csv}
    description = "Parses Windows Event Log JSON/CSV exports."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        if file_format == TelemetryFormat.csv:
            return parse_csv_records(content)
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        event_id = str(first_present(payload, "EventID", "Id", "event_id") or "unknown")
        provider = str(first_present(payload, "ProviderName", "Provider", "provider") or "windows")
        computer = str(first_present(payload, "Computer", "MachineName", "host") or "windows")
        message = str(
            first_present(payload, "Message", "message", "RenderedDescription") or provider
        )
        timestamp = coerce_timestamp(
            first_present(payload, "TimeCreated", "Created", "@timestamp")
        )
        return NormalizedTelemetry(
            event_type=f"windows_{event_id}",
            timestamp=timestamp,
            source=computer,
            summary=f"Windows Event {event_id}: {message}"[:300],
            raw=payload,
            metadata={"event_id": event_id, "provider": provider},
            tags=["windows", f"event-{event_id}"],
            confidence=80,
            observables={"host": computer, "event_id": event_id},
        )


class ZeekParser(TelemetryParser):
    name = "zeek"
    source_type = TelemetrySource.zeek
    supported_formats = {
        TelemetryFormat.json,
        TelemetryFormat.jsonl,
        TelemetryFormat.csv,
        TelemetryFormat.zeek_tsv,
    }
    description = "Parses Zeek JSON, CSV, and native TSV-style logs."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        if file_format in {TelemetryFormat.json, TelemetryFormat.jsonl}:
            return parse_json_records(content)
        if file_format == TelemetryFormat.csv:
            return parse_csv_records(content)
        return self._parse_zeek_tsv(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        timestamp = coerce_timestamp(first_present(payload, "ts", "timestamp"))
        uid = str(payload.get("uid") or "")
        src = str(first_present(payload, "id.orig_h", "src_ip") or "")
        dst = str(first_present(payload, "id.resp_h", "dest_ip") or "")
        service = str(first_present(payload, "service", "proto", "event_type") or "connection")
        domain = str(first_present(payload, "host", "query", "domain") or "")
        return NormalizedTelemetry(
            event_type=f"zeek_{service}",
            timestamp=timestamp,
            source=f"{src}->{dst}" if src or dst else "zeek",
            summary=f"Zeek {service} {src} to {dst}"[:300],
            raw=payload,
            metadata={"uid": uid, "service": service, "domain": domain},
            tags=["zeek", service],
            confidence=82,
            observables={"src_ip": src, "dest_ip": dst, "uid": uid, "domain": domain},
        )

    def _parse_zeek_tsv(self, content: bytes) -> list[RawTelemetryRecord]:
        fields: list[str] = []
        records: list[RawTelemetryRecord] = []
        for line_number, line in enumerate(decode_text(content).splitlines(), start=1):
            if not line:
                continue
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#"):
                continue
            if not fields:
                continue
            values = line.split("\t")
            records.append(RawTelemetryRecord(line_number, dict(zip(fields, values, strict=False))))
        return records
