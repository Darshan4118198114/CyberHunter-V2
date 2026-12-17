import re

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
        image = first_present(payload, "Image", "ProcessName", "process.executable", "image")
        command = first_present(payload, "CommandLine", "process.command_line", "command_line")
        parent_image = first_present(payload, "ParentImage", "parent_image")
        user = first_present(payload, "User", "user", "username")
        dest_ip = first_present(payload, "DestinationIp", "dest_ip")
        src_ip = first_present(payload, "SourceIp", "src_ip")
        dest_port = first_present(payload, "DestinationPort", "dest_port")
        src_port = first_present(payload, "SourcePort", "src_port")
        file_hash = first_present(payload, "Hashes", "sha256", "file_hash", "md5")
        source = str(first_present(payload, "Computer", "Hostname", "host.name", "host") or "sysmon")
        summary = f"Sysmon event {event_id}"
        if image:
            summary = f"{summary}: {image}"
        timestamp = coerce_timestamp(first_present(payload, "UtcTime", "TimeCreated", "@timestamp"))
        tags = ["sysmon", f"event-{event_id}"]
        if command:
            tags.append("process")
        observables: dict[str, str] = {
            "host": source,
            "process": str(image or ""),
            "command_line": str(command or ""),
        }
        if parent_image:
            observables["parent_process"] = str(parent_image)
        if user:
            observables["user"] = str(user)
        if src_ip:
            observables["src_ip"] = str(src_ip)
        if dest_ip:
            observables["dest_ip"] = str(dest_ip)
        if src_port:
            observables["src_port"] = str(src_port)
        if dest_port:
            observables["dest_port"] = str(dest_port)
        if file_hash:
            observables["file_hash"] = str(file_hash)
        return NormalizedTelemetry(
            event_type=f"sysmon_{event_id}",
            timestamp=timestamp,
            source=source,
            summary=summary[:300],
            raw=payload,
            metadata={"event_id": event_id, "command_line": command, "parent_image": parent_image},
            tags=tags,
            confidence=85,
            observables=observables,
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
        src_port = first_present(payload, "src_port")
        dest_port = first_present(payload, "dest_port")
        proto = str(payload.get("proto") or "")
        dns_obj = payload.get("dns") if isinstance(payload.get("dns"), dict) else {}
        http_obj = payload.get("http") if isinstance(payload.get("http"), dict) else {}
        domain = str(dns_obj.get("rrname") or http_obj.get("hostname") or payload.get("domain") or "")
        timestamp = coerce_timestamp(payload.get("timestamp"))
        observables: dict[str, str] = {"src_ip": src_ip, "dest_ip": dest_ip}
        if src_port is not None:
            observables["src_port"] = str(src_port)
        if dest_port is not None:
            observables["dest_port"] = str(dest_port)
        if proto:
            observables["protocol"] = proto
        if domain:
            observables["domain"] = domain
        return NormalizedTelemetry(
            event_type=str(payload.get("event_type") or "suricata_event"),
            timestamp=timestamp,
            source=f"{src_ip}->{dest_ip}" if src_ip or dest_ip else "suricata",
            summary=f"Suricata {signature}"[:300],
            raw=payload,
            metadata={
                "signature": signature,
                "category": alert.get("category"),
                "severity": alert.get("severity"),
                "proto": proto,
            },
            tags=["suricata", str(payload.get("event_type") or "event")],
            confidence=90 if alert else 75,
            observables=observables,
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
        user = first_present(payload, "TargetUserName", "SubjectUserName", "User", "user", "username")
        src_ip = first_present(payload, "IpAddress", "src_ip", "SourceNetworkAddress")
        dest_port = first_present(payload, "IpPort", "dest_port")
        process_name = first_present(payload, "NewProcessName", "ProcessName", "process_name")
        timestamp = coerce_timestamp(
            first_present(payload, "TimeCreated", "Created", "@timestamp")
        )
        observables: dict[str, str] = {"host": computer, "event_id": event_id}
        if user:
            observables["user"] = str(user)
        if src_ip:
            observables["src_ip"] = str(src_ip)
        if dest_port:
            observables["dest_port"] = str(dest_port)
        if process_name:
            observables["process"] = str(process_name)
        return NormalizedTelemetry(
            event_type=f"windows_{event_id}",
            timestamp=timestamp,
            source=computer,
            summary=f"Windows Event {event_id}: {message}"[:300],
            raw=payload,
            metadata={"event_id": event_id, "provider": provider, "message": message},
            tags=["windows", f"event-{event_id}"],
            confidence=80,
            observables=observables,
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
        src_port = first_present(payload, "id.orig_p", "src_port")
        dest_port = first_present(payload, "id.resp_p", "dest_port")
        proto = str(first_present(payload, "proto", "protocol") or "")
        service = str(first_present(payload, "service", "proto", "event_type") or "connection")
        domain = str(first_present(payload, "host", "query", "domain") or "")
        uri = str(first_present(payload, "uri") or "")
        orig_bytes = first_present(payload, "orig_bytes", "bytes_out")
        observables: dict[str, str] = {"src_ip": src, "dest_ip": dst, "uid": uid, "domain": domain}
        if src_port is not None:
            observables["src_port"] = str(src_port)
        if dest_port is not None:
            observables["dest_port"] = str(dest_port)
        if proto:
            observables["protocol"] = proto
        if uri:
            observables["uri"] = uri
        if orig_bytes is not None:
            observables["bytes_out"] = str(orig_bytes)
        return NormalizedTelemetry(
            event_type=f"zeek_{service}",
            timestamp=timestamp,
            source=f"{src}->{dst}" if src or dst else "zeek",
            summary=f"Zeek {service} {src} to {dst}"[:300],
            raw=payload,
            metadata={"uid": uid, "service": service, "domain": domain, "uri": uri},
            tags=["zeek", service],
            confidence=82,
            observables=observables,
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


class LinuxAuthLogParser(TelemetryParser):
    name = "linux-auth"
    source_type = TelemetrySource.linux_auth
    supported_formats = {
        TelemetryFormat.json,
        TelemetryFormat.jsonl,
        TelemetryFormat.csv,
        TelemetryFormat.syslog,
    }
    description = "Parses Linux authentication, SSH, PAM, and sudo logs (JSON/CSV/syslog)."

    _SYSLOG_RE = re.compile(
        r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[^\s]+)\s+"
        r"(?P<host>[^\s]+)\s+(?P<proc>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
    )
    _IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    _USER_RE = re.compile(r"(?:for (?:invalid user )?|user[=:\s]+)(?P<user>[A-Za-z0-9_.-]+)")

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        if file_format == TelemetryFormat.csv:
            return parse_csv_records(content)
        if file_format == TelemetryFormat.syslog:
            records: list[RawTelemetryRecord] = []
            for line_no, raw_line in enumerate(decode_text(content).splitlines(), start=1):
                line = raw_line.strip()
                if not line:
                    continue
                match = self._SYSLOG_RE.match(line)
                if match:
                    payload = match.groupdict()
                    ip_match = self._IP_RE.search(payload["msg"])
                    if ip_match:
                        payload["src_ip"] = ip_match.group(0)
                    user_match = self._USER_RE.search(payload["msg"])
                    if user_match:
                        payload["username"] = user_match.group("user")
                    records.append(RawTelemetryRecord(line_no, payload))
                else:
                    records.append(RawTelemetryRecord(line_no, {"msg": line}))
            return records
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        host = str(first_present(payload, "host", "hostname", "Computer") or "linux-host")
        proc = str(first_present(payload, "proc", "process", "program") or "sshd")
        msg = str(first_present(payload, "msg", "message", "Message") or "auth event")
        user = str(first_present(payload, "username", "user", "TargetUserName") or "")
        src_ip = str(first_present(payload, "src_ip", "IpAddress", "rhost") or "")
        if not src_ip:
            ip_match = self._IP_RE.search(msg)
            if ip_match:
                src_ip = ip_match.group(0)
        if not user:
            user_match = self._USER_RE.search(msg)
            if user_match:
                user = user_match.group("user")
        lowered = msg.lower()
        event_type = "linux_auth_event"
        if "failed password" in lowered or "authentication failure" in lowered:
            event_type = "linux_auth_failed"
        elif "accepted password" in lowered or "accepted publickey" in lowered:
            event_type = "linux_auth_accepted"
        elif "sudo" in proc.lower() or "sudo:" in lowered:
            event_type = "linux_sudo_exec"
        observables: dict[str, str] = {"host": host, "process": proc}
        if user:
            observables["user"] = user
        if src_ip:
            observables["src_ip"] = src_ip
        return NormalizedTelemetry(
            event_type=event_type,
            timestamp=coerce_timestamp(first_present(payload, "timestamp", "@timestamp", "ts")),
            source=host,
            summary=f"Linux {proc}: {msg}"[:300],
            raw=payload,
            metadata={"process": proc, "message": msg},
            tags=["linux", "auth", event_type],
            confidence=85,
            observables=observables,
        )


class FirewallLogParser(TelemetryParser):
    name = "firewall"
    source_type = TelemetrySource.firewall
    supported_formats = {
        TelemetryFormat.json,
        TelemetryFormat.jsonl,
        TelemetryFormat.csv,
        TelemetryFormat.syslog,
    }
    description = "Parses perimeter and host firewall telemetry (ALLOW/DROP/DENY)."

    _KV_RE = re.compile(r"([A-Za-z0-9_]+)=([^\s]+)")

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        if file_format == TelemetryFormat.csv:
            return parse_csv_records(content)
        if file_format == TelemetryFormat.syslog:
            records: list[RawTelemetryRecord] = []
            for line_no, raw_line in enumerate(decode_text(content).splitlines(), start=1):
                line = raw_line.strip()
                if not line:
                    continue
                kv = dict(self._KV_RE.findall(line))
                kv["raw_line"] = line
                records.append(RawTelemetryRecord(line_no, kv))
            return records
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        action = str(first_present(payload, "action", "disposition", "ACT") or "EVENT").upper()
        src_ip = str(first_present(payload, "src_ip", "SRC", "src", "source_ip") or "")
        dest_ip = str(first_present(payload, "dest_ip", "DST", "dst", "destination_ip") or "")
        src_port = first_present(payload, "src_port", "SPT", "sport")
        dest_port = first_present(payload, "dest_port", "DPT", "dport")
        proto = str(first_present(payload, "proto", "PROTO", "protocol") or "TCP").upper()
        bytes_out = first_present(payload, "bytes", "bytes_out", "LEN")
        host = str(first_present(payload, "host", "hostname", "firewall") or "perimeter-fw")
        observables: dict[str, str] = {"host": host, "protocol": proto}
        if src_ip:
            observables["src_ip"] = src_ip
        if dest_ip:
            observables["dest_ip"] = dest_ip
        if src_port is not None:
            observables["src_port"] = str(src_port)
        if dest_port is not None:
            observables["dest_port"] = str(dest_port)
        if bytes_out is not None:
            observables["bytes"] = str(bytes_out)
        return NormalizedTelemetry(
            event_type=f"firewall_{action.lower()}",
            timestamp=coerce_timestamp(first_present(payload, "timestamp", "@timestamp", "time")),
            source=f"{src_ip}->{dest_ip}" if src_ip or dest_ip else host,
            summary=f"Firewall {action} {proto} {src_ip}:{src_port or '*'} -> {dest_ip}:{dest_port or '*'}"[:300],
            raw=payload,
            metadata={"action": action, "proto": proto, "bytes": bytes_out},
            tags=["firewall", action.lower(), proto.lower()],
            confidence=85,
            observables=observables,
        )


class DnsTelemetryParser(TelemetryParser):
    name = "dns"
    source_type = TelemetrySource.dns
    supported_formats = {
        TelemetryFormat.json,
        TelemetryFormat.jsonl,
        TelemetryFormat.csv,
        TelemetryFormat.zeek_tsv,
    }
    description = "Parses DNS query and response logs for tunneling, DGA, and C2 lookup analysis."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        if file_format == TelemetryFormat.csv:
            return parse_csv_records(content)
        if file_format == TelemetryFormat.zeek_tsv:
            return ZeekParser()._parse_zeek_tsv(content)
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        query = str(first_present(payload, "query", "rrname", "qname", "domain", "host") or "")
        qtype = str(first_present(payload, "qtype_name", "qtype", "record_type") or "A")
        rcode = str(first_present(payload, "rcode_name", "rcode") or "NOERROR")
        src_ip = str(first_present(payload, "src_ip", "id.orig_h", "client_ip") or "")
        dest_ip = str(first_present(payload, "dest_ip", "id.resp_h", "server_ip") or "")
        observables: dict[str, str] = {}
        if query:
            observables["domain"] = query
        if src_ip:
            observables["src_ip"] = src_ip
        if dest_ip:
            observables["dest_ip"] = dest_ip
        return NormalizedTelemetry(
            event_type="dns_query",
            timestamp=coerce_timestamp(first_present(payload, "timestamp", "ts", "@timestamp")),
            source=src_ip or "dns-sensor",
            summary=f"DNS {qtype} query for {query or 'unknown'} ({rcode})"[:300],
            raw=payload,
            metadata={"query": query, "qtype": qtype, "rcode": rcode},
            tags=["dns", qtype.lower()],
            confidence=82,
            observables=observables,
        )


class EndpointTelemetryParser(TelemetryParser):
    name = "endpoint-telemetry"
    source_type = TelemetrySource.endpoint_telemetry
    supported_formats = {TelemetryFormat.json, TelemetryFormat.jsonl, TelemetryFormat.csv}
    description = "Parses EDR/endpoint process, file, privilege, and outbound network telemetry."

    def parse(self, content: bytes, file_format: TelemetryFormat) -> list[RawTelemetryRecord]:
        self.validate(content, file_format)
        if file_format == TelemetryFormat.csv:
            return parse_csv_records(content)
        return parse_json_records(content)

    def normalize(self, record: RawTelemetryRecord) -> NormalizedTelemetry:
        payload = record.payload
        host = str(first_present(payload, "hostname", "host", "computer", "endpoint") or "endpoint")
        user = str(first_present(payload, "username", "user", "account") or "")
        proc = str(first_present(payload, "process_name", "process", "image") or "")
        parent = str(first_present(payload, "parent_process", "parent_image") or "")
        cmd = str(first_present(payload, "command_line", "cmdline") or "")
        file_hash = str(first_present(payload, "file_hash", "sha256", "md5") or "")
        dest_ip = str(first_present(payload, "dest_ip", "remote_ip") or "")
        dest_port = first_present(payload, "dest_port", "remote_port")
        event_type = str(first_present(payload, "event_type", "action", "activity") or "endpoint_event")
        observables: dict[str, str] = {"host": host}
        if user:
            observables["user"] = user
        if proc:
            observables["process"] = proc
        if parent:
            observables["parent_process"] = parent
        if cmd:
            observables["command_line"] = cmd
        if file_hash:
            observables["file_hash"] = file_hash
        if dest_ip:
            observables["dest_ip"] = dest_ip
        if dest_port is not None:
            observables["dest_port"] = str(dest_port)
        return NormalizedTelemetry(
            event_type=event_type,
            timestamp=coerce_timestamp(first_present(payload, "timestamp", "@timestamp", "time")),
            source=host,
            summary=f"Endpoint {event_type} on {host}: {proc or cmd or 'activity'}"[:300],
            raw=payload,
            metadata={"process": proc, "parent_process": parent, "command_line": cmd},
            tags=["endpoint", event_type],
            confidence=86,
            observables=observables,
        )
