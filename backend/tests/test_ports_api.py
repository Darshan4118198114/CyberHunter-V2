"""Integration tests for CyberHunter Port Intelligence API endpoints."""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from cyberhunter.domain.enums import PortProtocol, UserRole
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


def test_port_intelligence_api_flow(client: TestClient, db: Session) -> None:
    UserService(db).create_user(
        email="analyst@example.com",
        full_name="Analyst User",
        password="StrongPassword123!",
        role=UserRole.analyst,
    )
    db.commit()
    headers = auth_headers(client, "analyst@example.com", "StrongPassword123!")

    # 1. Trigger Port Scan with simulated telemetry
    scan_payload = {
        "hostname": "prod-web-01",
        "os_type": "linux",
        "os_release": "6.1.0",
        "ip_addresses": ["10.0.0.10", "127.0.0.1"],
        "sockets": [
            {
                "protocol": "tcp",
                "address": "0.0.0.0",
                "port": 443,
                "ip_version": 4,
                "state": "listening",
                "process_id": 1001,
                "process_name": "nginx",
                "executable_path": "/usr/sbin/nginx",
            },
            {
                "protocol": "tcp",
                "address": "0.0.0.0",
                "port": 3306,
                "ip_version": 4,
                "state": "listening",
                "process_id": 1002,
                "process_name": "mysqld",
                "executable_path": "/usr/sbin/mysqld",
            },
        ],
    }
    scan_res = client.post("/api/v1/ports/scan", headers=headers, json=scan_payload)
    assert scan_res.status_code == 200
    scan_data = scan_res.json()
    assert scan_data["hostname"] == "prod-web-01"
    assert scan_data["scanned_sockets_count"] == 2
    assert scan_data["active_ports_count"] == 2
    host_id = scan_data["host_id"]

    # 2. Get Overview Metrics
    overview_res = client.get("/api/v1/ports/overview", headers=headers)
    assert overview_res.status_code == 200
    overview_data = overview_res.json()
    assert overview_data["total_hosts"] >= 1
    assert overview_data["total_listening_ports"] >= 2
    assert overview_data["tcp_ports"] >= 2

    # 3. List Monitored Hosts
    hosts_res = client.get("/api/v1/ports/hosts", headers=headers)
    assert hosts_res.status_code == 200
    assert any(h["id"] == host_id for h in hosts_res.json())

    # 4. List Ports with Filter
    ports_res = client.get(f"/api/v1/ports?host_id={host_id}&protocol=tcp", headers=headers)
    assert ports_res.status_code == 200
    ports_list = ports_res.json()
    assert len(ports_list) == 2
    port_3306 = next(p for p in ports_list if p["port"] == 3306)
    assert port_3306["service_name"] == "MySQL"
    assert port_3306["exposure"] == "network_accessible"

    # 5. Get Port Detail
    detail_res = client.get(f"/api/v1/ports/{port_3306['id']}", headers=headers)
    assert detail_res.status_code == 200
    assert detail_res.json()["service_name"] == "MySQL"
    assert len(detail_res.json()["risk_reasons"]) > 0

    # 6. Create Security Baseline
    baseline_payload = {
        "host_id": host_id,
        "protocol": "tcp",
        "port": 443,
        "address_pattern": "0.0.0.0",
        "process_name_pattern": "nginx*",
        "service_name": "HTTPS",
        "is_allowed": True,
        "description": "Approved production web ingress",
    }
    baseline_res = client.post("/api/v1/ports/baselines/create", headers=headers, json=baseline_payload)
    assert baseline_res.status_code == 201
    baseline_id = baseline_res.json()["id"]

    # 7. List Baselines
    list_base_res = client.get(f"/api/v1/ports/baselines/all?host_id={host_id}", headers=headers)
    assert list_base_res.status_code == 200
    assert any(b["id"] == baseline_id for b in list_base_res.json())

    # 8. List Events
    events_res = client.get(f"/api/v1/ports/events/all?host_id={host_id}", headers=headers)
    assert events_res.status_code == 200
    assert len(events_res.json()) >= 2

    # 9. List Alerts & Acknowledge
    alerts_res = client.get(f"/api/v1/ports/alerts/all?host_id={host_id}", headers=headers)
    assert alerts_res.status_code == 200
    alerts = alerts_res.json()
    if alerts:
        alert_id = alerts[0]["id"]
        ack_res = client.patch(f"/api/v1/ports/alerts/{alert_id}/acknowledge", headers=headers)
        assert ack_res.status_code == 200
        assert ack_res.json()["is_acknowledged"] is True

    # 10. Delete Baseline
    del_base_res = client.delete(f"/api/v1/ports/baselines/{baseline_id}", headers=headers)
    assert del_base_res.status_code == 204
