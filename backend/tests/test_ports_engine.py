"""Unit tests for the CyberHunter Port Intelligence Engine components."""

from cyberhunter.domain.enums import (
    BaselineStatus,
    ExposureLevel,
    PortAlertType,
    PortEventType,
    PortProtocol,
    PortState,
    RiskLevel,
    ServiceConfidence,
    Severity,
)
from cyberhunter.ports.alerts import AlertDeduplicator
from cyberhunter.ports.baseline import BaselineEngine, BaselineRule
from cyberhunter.ports.collector import (
    DiscoveredSocket,
    _deduplicate_sockets,
    _normalize_address,
    _parse_addr_port,
)
from cyberhunter.ports.exposure import classify_exposure
from cyberhunter.ports.response import ResponseEngine
from cyberhunter.ports.risk import RiskEngine
from cyberhunter.ports.service_mapper import ProcessServiceMapper, ServiceIdentity


def test_normalize_address():
    assert _normalize_address("127.0.0.1") == "127.0.0.1"
    assert _normalize_address("0.0.0.0") == "0.0.0.0"
    assert _normalize_address("*") == "0.0.0.0"
    assert _normalize_address("::") == "::"
    assert _normalize_address("[::]") == "::"
    assert _normalize_address("::1") == "::1"
    assert _normalize_address("[::1]") == "::1"
    assert _normalize_address("192.168.1.50") == "192.168.1.50"


def test_parse_addr_port():
    addr, port, ip_ver = _parse_addr_port("0.0.0.0:8080")
    assert addr == "0.0.0.0"
    assert port == 8080
    assert ip_ver == 4

    addr, port, ip_ver = _parse_addr_port("127.0.0.1:3306")
    assert addr == "127.0.0.1"
    assert port == 3306
    assert ip_ver == 4

    addr, port, ip_ver = _parse_addr_port("[::]:443")
    assert addr == "::"
    assert port == 443
    assert ip_ver == 6

    addr, port, ip_ver = _parse_addr_port(":::22")
    assert addr == "::"
    assert port == 22
    assert ip_ver == 6


def test_deduplicate_sockets():
    s1 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 80, 4, PortState.listening)
    s2 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 80, 4, PortState.listening)
    s3 = DiscoveredSocket(PortProtocol.tcp, "127.0.0.1", 80, 4, PortState.listening)
    unique = _deduplicate_sockets([s1, s2, s3])
    assert len(unique) == 2


def test_service_mapper_confirmed_signatures():
    mapper = ProcessServiceMapper()
    # MySQL
    svc = mapper.identify_service(PortProtocol.tcp, 3306, "mysqld")
    assert svc.service_name == "MySQL"
    assert svc.confidence == ServiceConfidence.confirmed
    assert svc.is_sensitive is True

    # PostgreSQL
    svc = mapper.identify_service(PortProtocol.tcp, 5432, "postgres")
    assert svc.service_name == "PostgreSQL"
    assert svc.confidence == ServiceConfidence.confirmed

    # SSH
    svc = mapper.identify_service(PortProtocol.tcp, 22, "sshd")
    assert svc.service_name == "OpenSSH"
    assert svc.confidence == ServiceConfidence.confirmed

    # Nginx
    svc = mapper.identify_service(PortProtocol.tcp, 80, "nginx")
    assert svc.service_name == "Nginx HTTP Server"
    assert svc.confidence == ServiceConfidence.confirmed
    assert svc.is_sensitive is False


def test_service_mapper_probable_and_unknown():
    mapper = ProcessServiceMapper()
    # Python script
    svc = mapper.identify_service(PortProtocol.tcp, 8000, "python.exe")
    assert "Python Web App" in svc.service_name
    assert svc.confidence == ServiceConfidence.probable

    # Unknown process on well-known port
    svc = mapper.identify_service(PortProtocol.tcp, 3306, "UNKNOWN")
    assert svc.service_name == "MySQL"
    assert svc.confidence == ServiceConfidence.probable

    # Unknown custom high port
    svc = mapper.identify_service(PortProtocol.tcp, 49152, "UNKNOWN")
    assert svc.confidence == ServiceConfidence.unknown


def test_exposure_classification():
    assert classify_exposure("127.0.0.1") == ExposureLevel.locally_accessible
    assert classify_exposure("::1") == ExposureLevel.locally_accessible
    assert classify_exposure("0.0.0.0") == ExposureLevel.network_accessible
    assert classify_exposure("::") == ExposureLevel.network_accessible
    assert classify_exposure("192.168.1.100") == ExposureLevel.network_accessible
    assert classify_exposure("10.0.0.5") == ExposureLevel.network_accessible
    assert classify_exposure("") == ExposureLevel.unknown


def test_risk_scoring_transparent_factors():
    risk_engine = RiskEngine()

    # Normal baseline-approved HTTPS service on localhost
    sock = DiscoveredSocket(PortProtocol.tcp, "127.0.0.1", 443, 4, PortState.listening, 100, "nginx")
    svc = ServiceIdentity("HTTPS", ServiceConfidence.confirmed, is_sensitive=False)
    eval_result = risk_engine.evaluate_risk(sock, svc, ExposureLevel.locally_accessible, BaselineStatus.approved)
    assert eval_result.risk_score < 25
    assert eval_result.risk_level == RiskLevel.low

    # Broadly exposed MySQL database with baseline violation
    sock_db = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 3306, 4, PortState.listening, 200, "mysqld")
    svc_db = ServiceIdentity("MySQL", ServiceConfidence.confirmed, is_sensitive=True)
    eval_db = risk_engine.evaluate_risk(sock_db, svc_db, ExposureLevel.network_accessible, BaselineStatus.violation, is_new_port=True)
    assert eval_db.risk_score >= 75
    assert eval_db.risk_level == RiskLevel.critical
    assert any("+30" in r for r in eval_db.reasons)
    assert any("+20" in r for r in eval_db.reasons)
    assert any("+15" in r for r in eval_db.reasons)


def test_alert_deduplication():
    from uuid import uuid4
    dedup = AlertDeduplicator(cooldown_seconds=3600)
    host_id = uuid4()

    # First check -> should alert
    assert dedup.should_alert(host_id, PortProtocol.tcp, 8080, PortAlertType.new_port_detected) is True
    # Immediate subsequent check -> should suppress duplicate
    assert dedup.should_alert(host_id, PortProtocol.tcp, 8080, PortAlertType.new_port_detected) is False
    # Different alert type on same port -> should alert
    assert dedup.should_alert(host_id, PortProtocol.tcp, 8080, PortAlertType.binding_changed) is True


def test_defensive_response_recommendations():
    resp_engine = ResponseEngine()
    recs = resp_engine.generate_recommendations(
        hostname="test-server",
        protocol="tcp",
        port=3306,
        address="0.0.0.0",
        process_name="mysqld",
        process_id=1234,
        risk_score=85,
        is_baseline_violation=True,
    )
    assert len(recs) >= 2
    assert any("iptables" in (r.suggested_command or "") for r in recs)
    assert any("kill -9" in (r.suggested_command or "") for r in recs)
