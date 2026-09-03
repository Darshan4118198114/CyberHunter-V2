"""Scenario tests for CyberHunter Port Intelligence Engine covering all Section 29 requirements."""

from sqlalchemy.orm import Session

from cyberhunter.domain.enums import (
    BaselineStatus,
    PortEventType,
    PortProtocol,
    PortState,
    RiskLevel,
    Severity,
)
from cyberhunter.ports.collector import DiscoveredSocket, HostInfo
from cyberhunter.services.port_service import PortService


def test_scenario_1_known_port_remains_open_no_repeated_alert(db: Session) -> None:
    """Scenario 1: Known port remains open -> Expected: No repeated alert."""
    service = PortService(db)
    host_info = HostInfo("server-01", "linux", "6.1.0", ["10.0.0.1", "127.0.0.1"])

    sock_443 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 443, 4, PortState.listening, 100, "nginx")

    # Initial scan
    res1 = service.process_scan_results(host_info, [sock_443])
    assert res1.active_ports_count == 1
    assert res1.new_ports_detected == 1

    # Second scan with exact same state
    res2 = service.process_scan_results(host_info, [sock_443])
    assert res2.active_ports_count == 1
    assert res2.new_ports_detected == 0
    assert res2.alerts_generated == 0  # No duplicate alert!


def test_scenario_2_new_port_opens_generates_opened_event(db: Session) -> None:
    """Scenario 2: New port opens -> Expected: PORT_OPENED event."""
    service = PortService(db)
    host_info = HostInfo("server-02", "linux", "6.1.0", ["10.0.0.2", "127.0.0.1"])

    sock_80 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 80, 4, PortState.listening, 101, "nginx")
    service.process_scan_results(host_info, [sock_80])

    # New port 8080 opens
    sock_8080 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 8080, 4, PortState.listening, 102, "python")
    res = service.process_scan_results(host_info, [sock_80, sock_8080])

    assert res.active_ports_count == 2
    assert res.new_ports_detected == 1

    events = service.list_events(host_id=res.host_id)
    assert any(e.port == 8080 and e.event_type == PortEventType.port_opened for e in events)


def test_scenario_3_port_closes_generates_closed_event(db: Session) -> None:
    """Scenario 3: Port closes -> Expected: PORT_CLOSED event."""
    service = PortService(db)
    host_info = HostInfo("server-03", "linux", "6.1.0", ["10.0.0.3", "127.0.0.1"])

    sock_80 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 80, 4, PortState.listening, 101, "nginx")
    sock_8080 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 8080, 4, PortState.listening, 102, "python")

    # Initial scan with both ports
    service.process_scan_results(host_info, [sock_80, sock_8080])

    # Port 8080 disappears
    res = service.process_scan_results(host_info, [sock_80])
    assert res.active_ports_count == 1
    assert res.closed_ports_detected == 1

    events = service.list_events(host_id=res.host_id)
    assert any(e.port == 8080 and e.event_type == PortEventType.port_closed for e in events)

    active_ports = service.list_port_observations(host_id=res.host_id, active_only=True)
    assert all(p.port != 8080 for p in active_ports)


def test_scenario_4_process_changes_generates_process_changed(db: Session) -> None:
    """Scenario 4: Process changes -> Expected: PROCESS_CHANGED."""
    service = PortService(db)
    host_info = HostInfo("server-04", "linux", "6.1.0", ["10.0.0.4", "127.0.0.1"])

    sock_java = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 8080, 4, PortState.listening, 201, "java")
    service.process_scan_results(host_info, [sock_java])

    # Process changes to python
    sock_python = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 8080, 4, PortState.listening, 202, "python")
    res = service.process_scan_results(host_info, [sock_python])

    events = service.list_events(host_id=res.host_id)
    assert any(e.port == 8080 and e.event_type == PortEventType.process_changed for e in events)


def test_scenario_5_binding_shifts_from_localhost_to_broad_network(db: Session) -> None:
    """Scenario 5: 127.0.0.1 binding becomes 0.0.0.0 -> Expected: BINDING_CHANGED + increased risk."""
    service = PortService(db)
    host_info = HostInfo("server-05", "linux", "6.1.0", ["10.0.0.5", "127.0.0.1"])

    sock_local = DiscoveredSocket(PortProtocol.tcp, "127.0.0.1", 8080, 4, PortState.listening, 301, "python")
    service.process_scan_results(host_info, [sock_local])
    obs_local = service.list_port_observations(host_id=service.get_or_create_host("server-05").id)[0]
    initial_risk_score = obs_local.risk_score

    # Binding shifts to 0.0.0.0
    sock_broad = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 8080, 4, PortState.listening, 301, "python")
    res = service.process_scan_results(host_info, [sock_broad])

    obs_broad = service.list_port_observations(host_id=res.host_id)[0]
    assert obs_broad.risk_score > initial_risk_score

    events = service.list_events(host_id=res.host_id)
    assert any(e.port == 8080 and e.event_type == PortEventType.binding_changed for e in events)


def test_scenario_6_unknown_process_starts_listening(db: Session) -> None:
    """Scenario 6: Unknown process starts listening -> Expected: HIGH-risk finding."""
    service = PortService(db)
    host_info = HostInfo("server-06", "linux", "6.1.0", ["10.0.0.6", "127.0.0.1"])

    # Establish baseline with port 80
    sock_80 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 80, 4, PortState.listening, 401, "nginx")
    service.process_scan_results(host_info, [sock_80])

    # Unknown process opens on unexpected port
    sock_unknown = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 4444, 4, PortState.listening, 402, "UNKNOWN")
    res = service.process_scan_results(host_info, [sock_80, sock_unknown])

    obs_unknown = next(p for p in res.ports if p.port == 4444)
    assert obs_unknown.risk_score >= 50
    assert obs_unknown.risk_level in (RiskLevel.high, RiskLevel.critical)
    assert any("Unknown" in r or "Unexpected" in r for r in obs_unknown.risk_reasons)


def test_scenario_7_database_service_broadly_exposed(db: Session) -> None:
    """Scenario 7: Database service becomes broadly exposed -> Expected: HIGH/CRITICAL finding."""
    service = PortService(db)
    host_info = HostInfo("server-07", "linux", "6.1.0", ["10.0.0.7", "127.0.0.1"])

    # Establish baseline with port 80
    sock_80 = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 80, 4, PortState.listening, 501, "nginx")
    service.process_scan_results(host_info, [sock_80])

    # Unexpected MySQL on 0.0.0.0
    sock_mysql = DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 3306, 4, PortState.listening, 502, "mysqld")
    res = service.process_scan_results(host_info, [sock_80, sock_mysql])

    obs_mysql = next(p for p in res.ports if p.port == 3306)
    assert obs_mysql.risk_score >= 70
    assert obs_mysql.risk_level in (RiskLevel.high, RiskLevel.critical)
    assert any("Sensitive service" in r for r in obs_mysql.risk_reasons)
    assert any("Broad network" in r for r in obs_mysql.risk_reasons)
