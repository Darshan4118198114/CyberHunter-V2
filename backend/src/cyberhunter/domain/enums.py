from enum import StrEnum


class UserRole(StrEnum):
    admin = "admin"
    analyst = "analyst"
    threat_hunter = "threat_hunter"
    viewer = "viewer"


class Severity(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class CaseStatus(StrEnum):
    open = "open"
    investigating = "investigating"
    contained = "contained"
    closed = "closed"


class EvidenceKind(StrEnum):
    indicator = "indicator"
    log = "log"
    file = "file"
    network_event = "network_event"
    note = "note"


class EvidenceStatus(StrEnum):
    active = "active"
    superseded = "superseded"
    retracted = "retracted"


class EvidenceRelationshipType(StrEnum):
    derived_from = "derived_from"
    supports = "supports"
    contradicts = "contradicts"
    duplicates = "duplicates"
    references = "references"


class ObservationType(StrEnum):
    indicator = "indicator"
    behavior = "behavior"
    identity = "identity"
    asset = "asset"
    network = "network"
    note = "note"


class InvestigationStatus(StrEnum):
    active = "active"
    paused = "paused"
    escalated = "escalated"
    completed = "completed"


class SessionStatus(StrEnum):
    active = "active"
    revoked = "revoked"
    expired = "expired"


class TelemetrySource(StrEnum):
    sysmon = "sysmon"
    zeek = "zeek"
    suricata = "suricata"
    windows_event_log = "windows_event_log"
    linux_auth = "linux_auth"
    firewall = "firewall"
    dns = "dns"
    endpoint_telemetry = "endpoint_telemetry"
    generic_json = "generic_json"
    generic_csv = "generic_csv"


class TelemetryFormat(StrEnum):
    json = "json"
    jsonl = "jsonl"
    csv = "csv"
    zeek_tsv = "zeek_tsv"
    syslog = "syslog"


class IngestionStatus(StrEnum):
    queued = "queued"
    processing = "processing"
    completed = "completed"
    failed = "failed"


class DetectionType(StrEnum):
    behavior = "behavior"
    rule = "rule"
    correlation = "correlation"


class RiskLevel(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class GraphNodeType(StrEnum):
    host = "Host"
    user = "User"
    ip = "IP"
    domain = "Domain"
    process = "Process"
    file = "File"
    registry = "Registry"
    investigation = "Investigation"
    case = "Case"
    evidence = "Evidence"
    ioc = "IOC"


class GraphRelationshipType(StrEnum):
    executed = "EXECUTED"
    downloaded = "DOWNLOADED"
    connected = "CONNECTED"
    communicated = "COMMUNICATED"
    created = "CREATED"
    modified = "MODIFIED"
    contains = "CONTAINS"
    supports = "SUPPORTS"
    indicates = "INDICATES"
    maps_to = "MAPS_TO"


class IOCType(StrEnum):
    ip = "ip"
    hash = "hash"
    url = "url"
    email = "email"
    registry = "registry"
    service = "service"
    domain = "domain"


class ThreatIntelProviderType(StrEnum):
    local = "local"
    stix_taxii = "stix_taxii"
    custom = "custom"


class PortProtocol(StrEnum):
    tcp = "tcp"
    udp = "udp"


class PortState(StrEnum):
    listening = "listening"
    bound = "bound"
    closed = "closed"
    unknown = "unknown"


class ExposureLevel(StrEnum):
    listening = "listening"
    locally_accessible = "locally_accessible"
    network_accessible = "network_accessible"
    internet_exposed = "internet_exposed"
    unknown = "unknown"


class BaselineStatus(StrEnum):
    approved = "approved"
    expected = "expected"
    unexpected = "unexpected"
    violation = "violation"
    unclassified = "unclassified"


class PortEventType(StrEnum):
    port_opened = "port_opened"
    port_closed = "port_closed"
    service_changed = "service_changed"
    process_changed = "process_changed"
    binding_changed = "binding_changed"
    exposure_changed = "exposure_changed"
    baseline_violation = "baseline_violation"


class PortAlertType(StrEnum):
    new_port_detected = "new_port_detected"
    unexpected_service_detected = "unexpected_service_detected"
    suspicious_process_listening = "suspicious_process_listening"
    sensitive_port_exposed = "sensitive_port_exposed"
    binding_changed = "binding_changed"
    service_changed = "service_changed"
    baseline_violation = "baseline_violation"


class ServiceConfidence(StrEnum):
    confirmed = "confirmed"
    probable = "probable"
    unknown = "unknown"


class DataEnvironment(StrEnum):
    live = "live"
    historical = "historical"
    simulated = "simulated"
    test = "test"


class EventClassification(StrEnum):
    observed_event = "observed_event"
    suspicious_activity = "suspicious_activity"
    potential_attack = "potential_attack"
    confirmed_incident = "confirmed_incident"


class AttackCategory(StrEnum):
    brute_force = "brute_force"
    port_scan = "port_scan"
    network_recon = "network_recon"
    malware_activity = "malware_activity"
    suspicious_process = "suspicious_process"
    c2_indicator = "c2_indicator"
    dns_tunneling = "dns_tunneling"
    lateral_movement = "lateral_movement"
    privilege_escalation = "privilege_escalation"
    suspicious_auth = "suspicious_auth"
    data_exfiltration = "data_exfiltration"
    ransomware = "ransomware"
    web_attack = "web_attack"
    phishing = "phishing"
    port_anomaly = "port_anomaly"
    behavioral_anomaly = "behavioral_anomaly"
    other = "other"


class IncidentStatus(StrEnum):
    new = "new"
    investigating = "investigating"
    contained = "contained"
    resolved = "resolved"
    false_positive = "false_positive"


class ResponseActionStatus(StrEnum):
    pending_approval = "pending_approval"
    approved = "approved"
    rejected = "rejected"
    executing = "executing"
    executed = "executed"
    failed = "failed"
    rolled_back = "rolled_back"
    cancelled = "cancelled"


class ResponseActionType(StrEnum):
    block_ip = "block_ip"
    block_domain = "block_domain"
    disable_session = "disable_session"
    isolate_endpoint = "isolate_endpoint"
    create_firewall_rule = "create_firewall_rule"
    trigger_notification = "trigger_notification"
    collect_forensics = "collect_forensics"
    escalate_incident = "escalate_incident"
    quarantine_file = "quarantine_file"
    disable_account = "disable_account"


class ThreatIntelVerdict(StrEnum):
    benign = "benign"
    suspicious = "suspicious"
    malicious = "malicious"
    unknown = "unknown"
    unavailable = "unavailable"


