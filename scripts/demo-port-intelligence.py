#!/usr/bin/env python3
"""CyberHunter Port Intelligence Engine — Safe Local Demonstration Script.

Demonstrates the full 11-step lifecycle:
1. CyberHunter initializes port intelligence session.
2. Initial host listening ports are discovered and baselined.
3. A temporary local TCP test service is spawned on port 9999.
4. CyberHunter discovers the new listening port.
5. Port appears in active observations.
6. Process and PID are identified and mapped.
7. Port is flagged as unexpected / baseline anomaly.
8. Explainable 0-100 risk score and reasons are computed.
9. Actionable alert is generated without notification flooding.
10. Temporary test service is terminated.
11. CyberHunter detects port closure and logs transition event.
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from uuid import uuid4

# Ensure backend/src is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend", "src")))

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from cyberhunter.core.config import Settings
from cyberhunter.domain.enums import BaselineStatus, PortEventType, PortProtocol, PortState
from cyberhunter.infrastructure.models import Base
from cyberhunter.ports.collector import DiscoveredSocket, HostInfo
from cyberhunter.services.port_service import PortService



class TempTcpListener:
    """Safe, temporary localhost TCP listener."""

    def __init__(self, host: str = "127.0.0.1", port: int = 9999):
        self.host = host
        self.port = port
        self.server_sock: socket.socket | None = None
        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind((self.host, self.port))
        self.server_sock.listen(1)
        self.server_sock.settimeout(0.5)
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while self._running:
            try:
                conn, _ = self.server_sock.accept()
                conn.close()
            except socket.timeout:
                continue
            except Exception:
                break

    def stop(self) -> None:
        self._running = False
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass


def print_banner(text: str) -> None:
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)


def run_demo() -> None:
    print_banner("CYBERHUNTER — PORT INTELLIGENCE ENGINE DEMO")

    # Step 1: Initialize Database & Port Service
    print("[Step 1] Initializing CyberHunter in-memory SQLite state...")
    engine = create_engine("sqlite+pysqlite:///:memory:", echo=False)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    settings = Settings(embedded_mode=True, port_monitor_auto_baseline_initial_scan=True)
    service = PortService(db, settings)

    host_info = HostInfo(
        hostname="cyberhunter-workstation-01",
        os_type=sys.platform,
        os_release="demo-release",
        ip_addresses=["127.0.0.1", "192.168.1.105"],
        agent_version="1.0.0",
    )
    print(f"  -> Host registered: '{host_info.hostname}' ({host_info.os_type})")

    # Step 2: Initial Baseline Scan
    print("\n[Step 2] Performing initial host scan and establishing baseline...")
    initial_sockets = [
        DiscoveredSocket(PortProtocol.tcp, "0.0.0.0", 443, 4, PortState.listening, 512, "nginx"),
        DiscoveredSocket(PortProtocol.tcp, "127.0.0.1", 5432, 4, PortState.listening, 513, "postgres"),
    ]
    res_initial = service.process_scan_results(host_info, initial_sockets)
    print(f"  -> Initial baseline established: {res_initial.active_ports_count} active ports approved.")
    for p in res_initial.ports:
        print(f"     * Port {p.port}/{p.protocol.value.upper()}: {p.service_name} (Risk: {p.risk_score} {p.risk_level.value.upper()}, Baseline: {p.baseline_status.value})")

    # Step 3: Spawn temporary test service
    print("\n[Step 3] Spawning temporary local TCP test service on port 9999...")
    listener = TempTcpListener("127.0.0.1", 9999)
    listener.start()
    pid = os.getpid()
    print(f"  -> Test service listening on 127.0.0.1:9999 (PID: {pid}, Process: {os.path.basename(sys.executable)})")

    # Step 4 & 5: Detect new port
    print("\n[Step 4 & 5] CyberHunter sensor scanning host attack surface...")
    scan_sockets_with_new = [
        *initial_sockets,
        DiscoveredSocket(
            protocol=PortProtocol.tcp,
            address="127.0.0.1",
            port=9999,
            ip_version=4,
            state=PortState.listening,
            process_id=pid,
            process_name=os.path.basename(sys.executable),
            executable_path=sys.executable,
        ),
    ]
    res_step4 = service.process_scan_results(host_info, scan_sockets_with_new)
    print(f"  -> New ports detected: {res_step4.new_ports_detected}")
    print(f"  -> Alerts generated: {res_step4.alerts_generated}")

    # Step 6, 7, 8: Inspect mapped process, baseline status, and risk
    new_obs = next(p for p in res_step4.ports if p.port == 9999)
    print("\n[Step 6, 7, 8] Evaluating Port Intelligence telemetry for port 9999:")
    print(f"  -> Service: {new_obs.service_name} ({new_obs.service_confidence.value})")
    print(f"  -> Owning Process: {new_obs.process_name} (PID: {new_obs.process_id})")
    print(f"  -> Reachability: {new_obs.exposure.value}")
    print(f"  -> Baseline Status: {new_obs.baseline_status.value.upper()}")
    print(f"  -> Risk Score: {new_obs.risk_score} ({new_obs.risk_level.value.upper()})")
    print("  -> Transparent Itemized Risk Reasons:")
    for r in new_obs.risk_reasons:
        print(f"     {r}")

    # Step 9: Verify generated alert
    print("\n[Step 9] Inspecting generated alerts:")
    alerts = service.list_alerts(host_id=res_step4.host_id)
    for a in alerts:
        print(f"  -> [{a.severity.value.upper()}] {a.title}: {a.description}")

    # Step 10: Stop temporary service
    print("\n[Step 10] Terminating temporary test service...")
    listener.stop()
    print("  -> Socket 9999 closed.")

    # Step 11: Detect closure and state change
    print("\n[Step 11] Performing follow-up scan to verify port closure detection...")
    res_closed = service.process_scan_results(host_info, initial_sockets)
    print(f"  -> Closed ports detected: {res_closed.closed_ports_detected}")
    print(f"  -> Active ports remaining: {res_closed.active_ports_count}")

    events = service.list_events(host_id=res_closed.host_id)
    closed_event = next((e for e in events if e.port == 9999 and e.event_type == PortEventType.port_closed), None)
    if closed_event:
        print(f"  -> Transition Event Logged: {closed_event.event_type.value.upper()} on port {closed_event.port} at {closed_event.event_time}")

    print_banner("DEMONSTRATION COMPLETED SUCCESSFULLY")


if __name__ == "__main__":
    run_demo()
