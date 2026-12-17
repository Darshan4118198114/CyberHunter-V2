from fastapi.testclient import TestClient

from cyberhunter.domain.enums import TelemetryFormat, TelemetrySource, UserRole
from cyberhunter.ingestion.registry import parser_registry
from cyberhunter.services.user_service import UserService

from .conftest import auth_headers


def _create_analyst_headers(client: TestClient, db) -> dict[str, str]:
    UserService(db).create_user(
        email="soc-analyst@example.com",
        full_name="SOC Lead Analyst",
        password="SocStrongPassword123!",
        role=UserRole.analyst,
    )
    db.commit()
    return auth_headers(client, "soc-analyst@example.com", "SocStrongPassword123!")


def _create_viewer_headers(client: TestClient, db) -> dict[str, str]:
    UserService(db).create_user(
        email="soc-viewer@example.com",
        full_name="SOC Viewer",
        password="SocViewerPassword123!",
        role=UserRole.viewer,
    )
    db.commit()
    return auth_headers(client, "soc-viewer@example.com", "SocViewerPassword123!")


def test_new_telemetry_parsers_normalize_correctly() -> None:
    linux_parser = parser_registry.get(TelemetrySource.linux_auth)
    linux_raw = linux_parser.parse(
        b"Dec 17 10:15:01 bastion-01 sshd[4412]: Failed password for invalid user admin from 198.51.100.77 port 51234 ssh2\n",
        TelemetryFormat.syslog,
    )
    assert len(linux_raw) == 1
    linux_norm = linux_parser.normalize(linux_raw[0])
    assert linux_norm.event_type == "linux_auth_failed"
    assert linux_norm.observables["src_ip"] == "198.51.100.77"
    assert linux_norm.observables["user"] == "admin"

    fw_parser = parser_registry.get(TelemetrySource.firewall)
    fw_raw = fw_parser.parse(
        b"2026-12-17T10:16:00Z edge-fw kernel: ACT=DROP SRC=203.0.113.45 DST=10.10.1.10 PROTO=TCP SPT=55123 DPT=445 LEN=60\n",
        TelemetryFormat.syslog,
    )
    fw_norm = fw_parser.normalize(fw_raw[0])
    assert fw_norm.event_type == "firewall_drop"
    assert fw_norm.observables["dest_port"] == "445"

    dns_parser = parser_registry.get(TelemetrySource.dns)
    dns_raw = dns_parser.parse(
        b'{"query":"a8f92k4m7x1z9q3w5e8r2t6y4u1i9o0p7a3s5d.c2.example","qtype_name":"TXT","src_ip":"10.10.4.19"}',
        TelemetryFormat.json,
    )
    dns_norm = dns_parser.normalize(dns_raw[0])
    assert dns_norm.observables["domain"].endswith("c2.example")


def test_controlled_attack_scenarios_detection_correlation_and_false_positive_guard(
    client: TestClient, db
) -> None:
    headers = _create_analyst_headers(client, db)

    # 1. Controlled multi-vector attack + 1 benign baseline event
    events = [
        # Brute-force burst (3 attempts from 198.51.100.77)
        *[
            {
                "source_type": "linux_auth",
                "detection_source": "test-sshd",
                "environment": "test",
                "src_ip": "198.51.100.77",
                "dest_ip": "10.10.2.15",
                "dest_port": 22,
                "protocol": "TCP",
                "hostname": "bastion-01",
                "username": "admin",
                "process_name": "sshd",
                "summary": f"Failed password for invalid user admin from 198.51.100.77 port {40000 + i}",
                "event_type": "linux_auth_failed",
                "raw": {"attempt": i},
            }
            for i in range(1, 4)
        ],
        # Port scan (4 distinct ports from 203.0.113.45)
        *[
            {
                "source_type": "firewall",
                "detection_source": "test-fw",
                "environment": "test",
                "src_ip": "203.0.113.45",
                "dest_ip": "10.10.1.10",
                "dest_port": port,
                "protocol": "TCP",
                "hostname": "edge-fw-01",
                "summary": f"Firewall DROP TCP 203.0.113.45 -> 10.10.1.10:{port}",
                "event_type": "firewall_drop",
                "raw": {"port": port},
            }
            for port in (22, 80, 443, 3389)
        ],
        # Encoded PowerShell
        {
            "source_type": "sysmon",
            "detection_source": "test-sysmon",
            "environment": "simulated",
            "hostname": "ws-finance-04",
            "username": "CORP\\jmiller",
            "process_name": "powershell.exe",
            "command_line": "powershell.exe -nop -w hidden -enc SQBFAFgA",
            "summary": "Encoded hidden PowerShell execution",
            "event_type": "sysmon_1",
            "raw": {"event_id": 1},
        },
        # C2 beacon on ws-finance-04
        {
            "source_type": "suricata",
            "detection_source": "test-suricata",
            "environment": "simulated",
            "src_ip": "10.10.8.42",
            "dest_ip": "198.51.100.210",
            "dest_port": 4444,
            "protocol": "TCP",
            "hostname": "ws-finance-04",
            "domain": "xj8k29qpmz991a.top",
            "summary": "ET MALWARE Possible Command and Control beacon",
            "event_type": "alert",
            "raw": {"signature": "ET MALWARE C2"},
        },
        # Data exfiltration on ws-finance-04
        {
            "source_type": "zeek",
            "detection_source": "test-zeek",
            "environment": "simulated",
            "src_ip": "10.10.8.42",
            "dest_ip": "198.51.100.210",
            "dest_port": 443,
            "protocol": "TCP",
            "hostname": "ws-finance-04",
            "bytes_out": 25_000_000,
            "summary": "Large outbound transfer to external IP",
            "event_type": "zeek_conn",
            "raw": {"orig_bytes": 25_000_000},
        },
        # DNS tunneling
        {
            "source_type": "dns",
            "detection_source": "test-dns",
            "environment": "test",
            "src_ip": "10.10.4.19",
            "dest_ip": "8.8.8.8",
            "dest_port": 53,
            "protocol": "UDP",
            "hostname": "dev-node-02",
            "domain": "a8f92k4m7x1z9q3w5e8r2t6y4u1i9o0p7a3s5d.tunnel.xyz",
            "summary": "High entropy long DNS TXT query",
            "event_type": "dns_query",
            "raw": {"qtype": "TXT"},
        },
        # Lateral movement
        {
            "source_type": "endpoint_telemetry",
            "detection_source": "test-edr",
            "environment": "test",
            "src_ip": "10.10.8.42",
            "dest_ip": "10.10.8.99",
            "dest_port": 445,
            "protocol": "TCP",
            "hostname": "dc-01",
            "username": "CORP\\jmiller",
            "process_name": "psexec.exe",
            "summary": "PsExec SMB lateral movement execution",
            "event_type": "lateral_exec",
            "raw": {"tool": "psexec"},
        },
        # Benign baseline event (false-positive check)
        {
            "source_type": "zeek",
            "detection_source": "test-zeek",
            "environment": "live",
            "src_ip": "10.10.1.50",
            "dest_ip": "10.10.1.5",
            "dest_port": 443,
            "protocol": "TCP",
            "hostname": "intranet-web",
            "summary": "Normal internal HTTPS healthcheck request",
            "event_type": "zeek_http",
            "raw": {"status_code": 200},
        },
    ]

    ingest = client.post(
        "/api/v1/soc/events/ingest",
        headers=headers,
        json={"environment": "test", "events": events},
    )
    assert ingest.status_code == 201
    body = ingest.json()
    assert body["ingested_count"] == len(events)
    assert body["deduplicated_count"] == 0
    assert len(body["incidents_created_or_updated"]) >= 1

    # Duplicate submission must be deduplicated cleanly
    dup = client.post(
        "/api/v1/soc/events/ingest",
        headers=headers,
        json={"environment": "test", "events": events[:2]},
    )
    assert dup.status_code == 201
    assert dup.json()["ingested_count"] == 0
    assert dup.json()["deduplicated_count"] == 2

    listed = client.get("/api/v1/soc/events", headers=headers).json()
    categories = {e["attack_category"] for e in listed}
    assert "brute_force" in categories
    assert "port_scan" in categories
    assert "suspicious_process" in categories
    assert "c2_indicator" in categories
    assert "data_exfiltration" in categories
    assert "dns_tunneling" in categories
    assert "lateral_movement" in categories

    # False-positive verification: benign event stays observed_event & low severity
    benign = next(e for e in listed if e["hostname"] == "intranet-web")
    assert benign["classification"] == "observed_event"
    assert benign["severity"] == "low"

    # Proactive assessment should identify multi-stage developing chain on ws-finance-04
    proactive = client.get("/api/v1/soc/proactive/assessment", headers=headers)
    assert proactive.status_code == 200
    chains = proactive.json()["active_chains"]
    assert any(c["target_entity"] == "ws-finance-04" and len(c["stages_observed"]) >= 2 for c in chains)

    # Threat hunting structured query & saved query
    hunt = client.post(
        "/api/v1/soc/hunt",
        headers=headers,
        json={"hostname": "ws-finance-04"},
    )
    assert hunt.status_code == 200
    assert hunt.json()["total_matches"] == 3

    saved = client.post(
        "/api/v1/soc/hunt/saved",
        headers=headers,
        json={"name": "Finance WS Hunt", "description": "Check ws-finance-04", "query_params": {"hostname": "ws-finance-04"}},
    )
    assert saved.status_code == 201
    assert len(client.get("/api/v1/soc/hunt/saved", headers=headers).json()) == 1

    # Timeline, attack graph, attribution
    timeline = client.get("/api/v1/soc/timeline", headers=headers)
    assert timeline.status_code == 200
    assert len(timeline.json()) >= len(events)

    graph = client.get("/api/v1/soc/attack-graph", headers=headers)
    assert graph.status_code == 200
    assert len(graph.json()["nodes"]) >= 5
    assert len(graph.json()["relationships"]) >= 5

    inc_id = body["incidents_created_or_updated"][0]
    attr = client.get(f"/api/v1/soc/attribution?incident_id={inc_id}", headers=headers)
    assert attr.status_code == 200
    attr_body = attr.json()
    assert "Single IPs" in attr_body["uncertainty_notice"]
    assert all(0.0 < c["probability"] <= 0.90 for c in attr_body["candidates"])
    assert len(attr_body["alternative_explanations"]) >= 2

    # Command Centre posture
    posture = client.get("/api/v1/soc/posture", headers=headers)
    assert posture.status_code == 200
    p_data = posture.json()
    assert p_data["total_security_events"] == len(events)
    assert p_data["environment_breakdown"]["test"] >= 1
    assert p_data["environment_breakdown"]["simulated"] >= 1
    assert p_data["environment_breakdown"]["live"] == 1


def test_threat_intel_lookup_caching_and_mitre_coverage(client: TestClient, db) -> None:
    headers = _create_analyst_headers(client, db)

    status_resp = client.get("/api/v1/intelligence/plugins/status", headers=headers)
    assert status_resp.status_code == 200
    names = {p["name"] for p in status_resp.json()}
    assert {"local-heuristics", "abuseipdb", "virustotal", "alienvault-otx", "misp", "opencti"}.issubset(names)

    lookup = client.post(
        "/api/v1/intelligence/lookup",
        headers=headers,
        json={"ioc_type": "domain", "value": "a8f92k4m7x1z9q3w5e8r2t6y4u1i9o0p7a3s5d.xyz"},
    )
    assert lookup.status_code == 200
    res = lookup.json()
    assert res["aggregated_verdict"] == "suspicious"
    # Unconfigured external APIs must honestly report unconfigured, never fabricated
    vt = next(r for r in res["provider_results"] if r["provider"] == "virustotal")
    assert vt["status"] == "unconfigured"
    assert vt["verdict"] == "unavailable"

    # Second lookup hits cache for local-heuristics
    cached_lookup = client.post(
        "/api/v1/intelligence/lookup",
        headers=headers,
        json={"ioc_type": "domain", "value": "a8f92k4m7x1z9q3w5e8r2t6y4u1i9o0p7a3s5d.xyz"},
    )
    assert cached_lookup.status_code == 200
    local_res = next(r for r in cached_lookup.json()["provider_results"] if r["provider"] == "local-heuristics")
    assert local_res["status"] == "cached"

    coverage = client.get("/api/v1/intelligence/mitre/coverage", headers=headers)
    assert coverage.status_code == 200
    assert coverage.json()["total_techniques"] >= 15
    assert coverage.json()["coverage_percentage"] >= 80


def test_incident_lifecycle_response_rbac_approval_rollback_and_emergency_stop(
    client: TestClient, db
) -> None:
    analyst_headers = _create_analyst_headers(client, db)
    viewer_headers = _create_viewer_headers(client, db)

    # Create incident
    inc = client.post(
        "/api/v1/soc/incidents",
        headers=analyst_headers,
        json={
            "title": "Confirmed C2 Staging on ws-01",
            "description": "Investigating active outbound C2 channel.",
            "severity": "high",
            "environment": "live",
        },
    )
    assert inc.status_code == 201
    inc_id = inc.json()["id"]

    # Add note and update lifecycle status
    note = client.post(
        f"/api/v1/soc/incidents/{inc_id}/notes",
        headers=analyst_headers,
        json={"note": "Confirmed unauthorized process execution."},
    )
    assert note.status_code == 200
    assert len(note.json()["investigation_notes"]) == 1

    upd = client.patch(
        f"/api/v1/soc/incidents/{inc_id}",
        headers=analyst_headers,
        json={"status": "contained", "resolution_details": "Host isolated pending reimage."},
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "contained"

    # Viewer RBAC check: viewer cannot request response actions
    viewer_req = client.post(
        "/api/v1/soc/responses/request",
        headers=viewer_headers,
        json={
            "incident_id": inc_id,
            "action_type": "collect_forensics",
            "target": "ws-01",
            "rationale": "Viewer should be denied.",
        },
    )
    assert viewer_req.status_code == 403

    # Request destructive action without configured webhook -> must require approval & fail honestly when executed
    block_req = client.post(
        "/api/v1/soc/responses/request",
        headers=analyst_headers,
        json={
            "incident_id": inc_id,
            "action_type": "block_ip",
            "target": "198.51.100.77",
            "rationale": "Block external scanner IP.",
        },
    )
    assert block_req.status_code == 201
    block_id = block_req.json()["id"]
    assert block_req.json()["status"] == "pending_approval"

    # Direct execute before approval must be blocked (409)
    pre_exec = client.post(f"/api/v1/soc/responses/{block_id}/execute", headers=analyst_headers)
    assert pre_exec.status_code == 409

    # Approve & execute -> missing CH_FIREWALL_WEBHOOK_URL produces honest failed state
    decided = client.post(
        f"/api/v1/soc/responses/{block_id}/decide",
        headers=analyst_headers,
        json={"approve": True, "execute_now": True},
    )
    assert decided.status_code == 200
    assert decided.json()["status"] == "failed"
    assert decided.json()["execution_mode"] == "missing_integration"

    # Request and execute real local account disable + rollback
    acct_req = client.post(
        "/api/v1/soc/responses/request",
        headers=analyst_headers,
        json={
            "incident_id": inc_id,
            "action_type": "disable_account",
            "target": "soc-viewer@example.com",
            "rationale": "Disable compromised test account.",
        },
    )
    acct_id = acct_req.json()["id"]
    acct_exec = client.post(
        f"/api/v1/soc/responses/{acct_id}/decide",
        headers=analyst_headers,
        json={"approve": True, "execute_now": True},
    )
    assert acct_exec.status_code == 200
    assert acct_exec.json()["status"] == "executed"
    assert acct_exec.json()["execution_mode"] == "local_verified"

    rolled = client.post(
        f"/api/v1/soc/responses/{acct_id}/rollback",
        headers=analyst_headers,
        json={"reason": "False alarm verification completed."},
    )
    assert rolled.status_code == 200
    assert rolled.json()["status"] == "rolled_back"

    # Emergency Stop halts execution
    stop = client.post(
        "/api/v1/soc/responses/emergency-stop",
        headers=analyst_headers,
        json={"active": True, "reason": "Halt containment during change freeze"},
    )
    assert stop.status_code == 200
    assert stop.json()["emergency_stop_active"] is True

    halted_req = client.post(
        "/api/v1/soc/responses/request",
        headers=analyst_headers,
        json={
            "incident_id": inc_id,
            "action_type": "collect_forensics",
            "target": "ws-01",
            "rationale": "Should be halted by emergency stop.",
            "execute_immediately": True,
        },
    )
    assert halted_req.status_code == 423


def test_forensics_integrity_and_stream_status(client: TestClient, db) -> None:
    headers = _create_analyst_headers(client, db)
    case = client.post(
        "/api/v1/cases",
        headers=headers,
        json={"title": "Forensic Integrity Case", "description": "Verify SHA-256 sealing.", "severity": "medium"},
    )
    assert case.status_code == 201
    case_id = case.json()["id"]

    ev = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        json={
            "kind": "log",
            "source": "sysmon",
            "summary": "Process creation log",
            "confidence": 90,
            "content": {"pid": 1234, "image": "cmd.exe"},
            "metadata": {},
            "tags": ["sysmon"],
        },
    )
    assert ev.status_code == 201

    forensics = client.get("/api/v1/soc/forensics/evidence", headers=headers)
    assert forensics.status_code == 200
    items = forensics.json()
    assert len(items) == 1
    assert items[0]["integrity_status"] == "verified"

    stream_status = client.get("/api/v1/stream/status", headers=headers)
    assert stream_status.status_code == 200
    assert stream_status.json()["connected"] is True
