from __future__ import annotations

import csv
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent / "cyberhunter_publication_package"
SCRIPTS = PACKAGE / "scripts"
sys.path.insert(0, str(SCRIPTS))

import build_figures as bf  # noqa: E402


bf.OUT = HERE


def n(i, x, y, w, h, label, color="blue", kind="box"):
    return bf.n(i, x, y, w, h, label, color, kind)


FIGURES = [
    (
        "article_fig01_system_framework",
        "CyberHunter system framework",
        "An evidence-centric framework connecting heterogeneous telemetry to analyst-governed investigation",
        [
            n("sources", 55, 155, 155, 90, "Sysmon | Zeek | Suricata | Windows | CTI", "gray"),
            n("ingest", 260, 155, 160, 90, "Validate, parse, and normalize", "cyan"),
            n("ledger", 470, 135, 185, 130, "Immutable evidence ledger, versions, lineage, and case context", "green"),
            n("detect", 710, 105, 165, 78, "Detection and correlation", "blue"),
            n("graph", 710, 220, 165, 78, "Knowledge graph and hunting", "violet"),
            n("intel", 710, 335, 165, 78, "IOC and ATT&CK intelligence", "amber"),
            n("assist", 930, 105, 185, 78, "Evidence-cited assistant", "amber"),
            n("cases", 930, 220, 185, 78, "Cases, observations, and investigations", "navy"),
            n("decision", 930, 335, 185, 78, "Analyst review and approved action", "rose"),
            n("platform", 260, 485, 855, 72, "FastAPI + React | PostgreSQL | Neo4j | Elasticsearch | Redis | audit and RBAC", "gray", "pill"),
        ],
        [
            ("sources", "ingest", "collect", False),
            ("ingest", "ledger", "persist", False),
            ("ledger", "detect", "evidence", False),
            ("ledger", "graph", "project", False),
            ("ledger", "intel", "extract", False),
            ("detect", "assist", "findings", False),
            ("graph", "cases", "relationships", False),
            ("intel", "decision", "context", False),
            ("assist", "decision", "recommend", False),
            ("cases", "decision", "review", False),
            ("ledger", "platform", "store", True),
        ],
        None,
        "The evidence ledger is authoritative; graph, search, intelligence, and assistant outputs remain traceable analytical projections.",
    ),
    (
        "article_fig02_working_flow",
        "CyberHunter end-to-end working flow",
        "The implemented path from telemetry upload to an auditable, analyst-controlled investigation outcome",
        [
            n("upload", 45, 170, 125, 74, "1  Upload telemetry", "gray"),
            n("validate", 200, 170, 125, 74, "2  Validate and parse", "cyan"),
            n("normalize", 355, 170, 125, 74, "3  Normalize record", "blue"),
            n("evidence", 510, 170, 125, 74, "4  Create immutable evidence", "green"),
            n("detect", 665, 170, 125, 74, "5  Detect and correlate", "amber"),
            n("hunt", 820, 170, 125, 74, "6  Graph hunt and enrich", "violet"),
            n("explain", 975, 170, 165, 74, "7  Explain with evidence citations", "navy"),
            n("review", 820, 360, 320, 78, "8  Analyst accepts, rejects, edits, or defers", "rose", "pill"),
            n("record", 355, 360, 400, 78, "9  Record decision, audit event, and reusable learning", "gray", "pill"),
            n("retry", 45, 360, 245, 78, "Invalid input: quarantine with parser diagnostics", "rose"),
        ],
        [
            ("upload", "validate", "job", False),
            ("validate", "normalize", "accepted", False),
            ("normalize", "evidence", "version", False),
            ("evidence", "detect", "signals", False),
            ("detect", "hunt", "context", False),
            ("hunt", "explain", "findings", False),
            ("explain", "review", "recommend", False),
            ("review", "record", "decision", False),
            ("validate", "retry", "invalid", True),
            ("record", "evidence", "new evidence", True),
        ],
        None,
        "No autonomous containment or hack-back is performed; defensive action remains behind authorization controls.",
    ),
    (
        "article_fig03_implemented_functionality",
        "Implemented CyberHunter functionality",
        "Repository-grounded capabilities exposed through the analyst console and versioned API",
        [
            n("core", 465, 245, 270, 110, "Evidence-centric investigation platform", "navy", "pill"),
            n("auth", 65, 105, 210, 78, "Authentication, sessions, RBAC, and lockout", "blue"),
            n("case", 65, 235, 210, 78, "Case lifecycle, timeline, observations, and investigations", "green"),
            n("evidence", 65, 365, 210, 78, "Immutable evidence, versioning, search, and relationships", "cyan"),
            n("ingest", 330, 105, 210, 78, "Plugin-based telemetry ingestion", "cyan"),
            n("detect", 660, 105, 210, 78, "Behavior, rule, risk, and correlation detection", "amber"),
            n("graph", 925, 105, 210, 78, "Graph synchronization, exploration, and campaigns", "violet"),
            n("intel", 925, 235, 210, 78, "IOC extraction and ATT&CK mapping", "amber"),
            n("assistant", 925, 365, 210, 78, "Summaries, explanations, reports, and Attack DNA", "rose"),
            n("enterprise", 660, 495, 210, 78, "Dashboards, plugins, audit, metrics, and reporting", "gray"),
            n("search", 330, 495, 210, 78, "Advanced search with database fallback", "blue"),
        ],
        [
            ("auth", "core", "control", False),
            ("case", "core", "organize", False),
            ("evidence", "core", "preserve", False),
            ("ingest", "core", "supply", False),
            ("detect", "core", "analyze", False),
            ("graph", "core", "relate", False),
            ("intel", "core", "enrich", False),
            ("assistant", "core", "explain", False),
            ("enterprise", "core", "operate", False),
            ("search", "core", "retrieve", False),
        ],
        None,
        "Capability labels are based on implemented routers, services, tests, and frontend workspaces in the inspected repository.",
    ),
    (
        "article_fig04_functional_verification_results",
        "Functional verification results",
        "Current backend suite: 17 of 17 tests passed in 19.47 s on 4 August 2026",
        [
            n("total", 465, 215, 270, 150, "17 / 17 PASSED\n100% functional test pass rate", "green", "pill"),
            n("identity", 65, 120, 220, 82, "Identity and access\n5 tests passed", "blue"),
            n("case", 65, 255, 220, 82, "Cases and evidence\n1 test passed", "cyan"),
            n("pipeline", 65, 390, 220, 82, "Ingestion and detection\n2 tests passed", "amber"),
            n("graph", 915, 120, 220, 82, "Graph and intelligence\n1 test passed", "violet"),
            n("assist", 915, 255, 220, 82, "Assistant, enterprise, and search\n2 tests passed", "rose"),
            n("ops", 915, 390, 220, 82, "Health, contracts, and release operations\n6 tests passed", "gray"),
            n("scope", 300, 505, 600, 70, "Verified: API/interface behavior | Not measured: accuracy, calibration, scalability, or analyst effectiveness", "navy", "pill"),
        ],
        [
            ("identity", "total", "5", False),
            ("case", "total", "1", False),
            ("pipeline", "total", "2", False),
            ("graph", "total", "1", False),
            ("assist", "total", "2", False),
            ("ops", "total", "6", False),
            ("total", "scope", "scope", False),
        ],
        None,
        "One non-failing Starlette/httpx deprecation warning was reported; service integrations were exercised with test fixtures and fallbacks.",
    ),
    (
        "article_fig05_telemetry_ingestion_pipeline",
        "Telemetry ingestion and integrity pipeline",
        "Plugin-based processing converts heterogeneous security records into traceable evidence",
        [
            n("sources", 45, 145, 150, 255, "INPUT SOURCES\n\nSysmon\nZeek\nSuricata EVE\nWindows events\nGeneric JSON/CSV", "gray"),
            n("upload", 245, 170, 145, 80, "Upload and create durable job", "cyan"),
            n("hash", 245, 315, 145, 80, "Verify upload SHA-256 digest", "blue"),
            n("registry", 445, 105, 165, 72, "Select parser plugin", "violet"),
            n("validate", 445, 215, 165, 72, "Validate structure and required fields", "amber"),
            n("parse", 445, 325, 165, 72, "Parse source-specific record", "cyan"),
            n("normalize", 665, 160, 175, 92, "Normalize time, entities, action, and outcome", "green"),
            n("fingerprint", 665, 305, 175, 92, "Attach upload and record fingerprints", "blue"),
            n("evidence", 895, 145, 210, 115, "Create immutable evidence record with raw reference", "navy"),
            n("queue", 895, 320, 210, 82, "Complete job and clear queued raw payload", "green"),
            n("invalid", 445, 475, 395, 72, "Invalid record: retain parser diagnostics and reject safely", "rose", "pill"),
        ],
        [
            ("sources", "upload", "collect", False),
            ("upload", "hash", "persist", False),
            ("upload", "registry", "dispatch", False),
            ("registry", "validate", "schema", False),
            ("validate", "parse", "accepted", False),
            ("parse", "normalize", "fields", False),
            ("hash", "fingerprint", "digest", False),
            ("normalize", "evidence", "canonical", False),
            ("fingerprint", "evidence", "integrity", False),
            ("evidence", "queue", "commit", False),
            ("validate", "invalid", "invalid", True),
        ],
        None,
        "Supported collectors and parser behavior are derived from the ingestion registry, plugins, contracts, and API tests.",
    ),
    (
        "article_fig06_detection_investigation_flow",
        "Detection-to-investigation functionality",
        "Detections become explainable investigation artifacts instead of isolated, context-free alerts",
        [
            n("evidence", 50, 205, 155, 86, "Active evidence versions", "green"),
            n("behavior", 265, 105, 155, 75, "Behavior detection", "blue"),
            n("rule", 265, 220, 155, 75, "Rule detection", "amber"),
            n("correlate", 265, 335, 155, 75, "Evidence correlation", "violet"),
            n("signals", 485, 185, 175, 125, "Deduplicate signals and cap repeated behavior categories", "cyan"),
            n("risk", 720, 105, 165, 75, "Deterministic risk score", "rose"),
            n("timeline", 720, 220, 165, 75, "Evidence-linked timeline", "blue"),
            n("links", 720, 335, 165, 75, "Case and evidence links", "green"),
            n("observation", 945, 120, 175, 82, "Observation with supporting evidence IDs", "navy"),
            n("investigation", 945, 250, 175, 82, "Investigation summary and hypothesis", "violet"),
            n("case", 945, 380, 175, 82, "Case triage and analyst review", "amber"),
            n("guard", 265, 500, 620, 68, "Guardrails: idempotent runs | inactive versions excluded | generic network telemetry alone is not malicious", "gray", "pill"),
        ],
        [
            ("evidence", "behavior", "events", False),
            ("evidence", "rule", "matches", False),
            ("evidence", "correlate", "keys", False),
            ("behavior", "signals", "signal", False),
            ("rule", "signals", "signal", False),
            ("correlate", "signals", "relationship", False),
            ("signals", "risk", "score", False),
            ("signals", "timeline", "order", False),
            ("signals", "links", "connect", False),
            ("risk", "observation", "explain", False),
            ("timeline", "investigation", "context", False),
            ("links", "case", "associate", False),
            ("observation", "investigation", "support", False),
            ("investigation", "case", "triage", False),
        ],
        None,
        "Risk scores support deterministic triage; they are not calibrated breach probabilities.",
    ),
    (
        "article_fig07_threat_hunting_graph",
        "Threat-hunting knowledge graph",
        "Typed entities and evidence relationships support pivots, case exploration, and campaign grouping",
        [
            n("case", 505, 95, 190, 72, "Case and investigation", "navy", "pill"),
            n("evidence", 505, 245, 190, 92, "Evidence event\nversion + provenance", "green", "pill"),
            n("host", 85, 120, 135, 62, "Host", "blue", "pill"),
            n("user", 85, 255, 135, 62, "User", "blue", "pill"),
            n("process", 285, 120, 140, 62, "Process", "cyan", "pill"),
            n("file", 285, 390, 140, 62, "File / hash", "cyan", "pill"),
            n("ip", 775, 120, 140, 62, "IP / domain", "violet", "pill"),
            n("registry", 775, 390, 140, 62, "Registry / service", "violet", "pill"),
            n("technique", 980, 120, 155, 62, "ATT&CK technique", "amber", "pill"),
            n("campaign", 980, 255, 155, 62, "Campaign group", "rose", "pill"),
            n("search", 505, 455, 190, 78, "Natural hunt filters and graph exploration", "gray", "pill"),
        ],
        [
            ("host", "process", "executes", False),
            ("user", "process", "launches", False),
            ("process", "file", "creates", False),
            ("process", "ip", "connects", False),
            ("evidence", "process", "observes", False),
            ("evidence", "file", "contains", False),
            ("evidence", "ip", "indicates", False),
            ("evidence", "registry", "modifies", False),
            ("evidence", "case", "supports", False),
            ("ip", "technique", "context", True),
            ("technique", "campaign", "groups", True),
            ("case", "campaign", "similarity", True),
            ("evidence", "search", "index", False),
        ],
        None,
        "Dashed relations are analytical hypotheses; observed evidence and provenance remain distinguishable.",
    ),
    (
        "article_fig08_evidence_lifecycle",
        "Immutable evidence lifecycle and chain of custody",
        "Corrections create linked versions while provenance, integrity, and analyst actions remain auditable",
        [
            n("collect", 55, 160, 150, 80, "Collect source record", "gray"),
            n("hash", 255, 160, 150, 80, "Hash and timestamp", "blue"),
            n("v1", 455, 135, 165, 130, "Evidence v1\nactive\nraw reference\nsource metadata", "green"),
            n("use", 680, 90, 165, 78, "Search, correlate, and cite", "cyan"),
            n("review", 680, 205, 165, 78, "Analyst review", "amber"),
            n("correct", 680, 320, 165, 78, "Correction or enrichment", "violet"),
            n("v2", 905, 135, 165, 130, "Evidence v2\nactive\nlinked to v1\nnew fingerprint", "green"),
            n("status", 905, 330, 165, 78, "v1 superseded or retracted", "rose"),
            n("audit", 455, 455, 390, 80, "Audit trail: actor, time, operation, evidence IDs, and rationale", "navy", "pill"),
        ],
        [
            ("collect", "hash", "acquire", False),
            ("hash", "v1", "create", False),
            ("v1", "use", "retrieve", False),
            ("v1", "review", "inspect", False),
            ("review", "correct", "revise", False),
            ("correct", "v2", "new version", False),
            ("v2", "status", "supersedes", False),
            ("v1", "audit", "record", False),
            ("v2", "audit", "record", False),
            ("audit", "review", "reproduce", True),
        ],
        None,
        "Existing evidence is never edited in place; version and relationship records preserve the investigation history.",
    ),
    (
        "article_fig09_assistant_governance",
        "Evidence-cited AI assistant governance",
        "The assistant explains and recommends while authorization and execution remain human-controlled",
        [
            n("question", 50, 185, 155, 78, "Analyst question or case request", "gray"),
            n("context", 255, 105, 165, 78, "Retrieve case and evidence context", "cyan"),
            n("dna", 255, 250, 165, 78, "Compare Attack DNA with historical cases", "violet"),
            n("assistant", 485, 165, 180, 105, "Generate summary, explanation, report, or next-step guidance", "amber"),
            n("citations", 725, 90, 165, 78, "Attach supporting evidence IDs", "green"),
            n("limits", 725, 210, 165, 78, "State uncertainty and constraints", "rose"),
            n("recommend", 725, 330, 165, 78, "Recommend approved defensive option", "blue"),
            n("review", 950, 145, 170, 90, "Analyst accepts, rejects, edits, or defers", "navy"),
            n("action", 950, 310, 170, 90, "Authorized defensive workflow", "green"),
            n("audit", 485, 475, 405, 72, "Audit prompt, evidence versions, response, decision, and model/rule context", "gray", "pill"),
        ],
        [
            ("question", "context", "scope", False),
            ("question", "dna", "compare", False),
            ("context", "assistant", "evidence", False),
            ("dna", "assistant", "similarity", False),
            ("assistant", "citations", "support", False),
            ("assistant", "limits", "qualify", False),
            ("assistant", "recommend", "suggest", False),
            ("citations", "review", "verify", False),
            ("limits", "review", "consider", False),
            ("recommend", "review", "approval", False),
            ("review", "action", "authorized", False),
            ("assistant", "audit", "record", False),
            ("review", "audit", "decision", False),
        ],
        None,
        "The assistant does not attack systems, execute containment autonomously, or perform hack-back.",
    ),
    (
        "article_fig10_deployment_architecture",
        "CyberHunter prototype deployment architecture",
        "Containerized services separate the analyst interface, API, worker, durable stores, and analytical projections",
        [
            n("analyst", 45, 155, 145, 75, "Analyst browser", "blue"),
            n("web", 235, 155, 145, 75, "React + Nginx web console", "gray"),
            n("api", 425, 125, 160, 95, "FastAPI /api/v1 service", "cyan"),
            n("worker", 425, 300, 160, 80, "Background worker", "cyan"),
            n("pg", 655, 75, 165, 75, "PostgreSQL evidence ledger", "green"),
            n("neo", 655, 185, 165, 75, "Neo4j graph projection", "violet"),
            n("es", 655, 295, 165, 75, "Elasticsearch retrieval", "amber"),
            n("redis", 655, 405, 165, 75, "Redis cache and job queue", "rose"),
            n("telemetry", 900, 105, 190, 75, "Telemetry upload and parser plugins", "navy"),
            n("intel", 900, 235, 190, 75, "Threat-intelligence plugins", "navy"),
            n("reports", 900, 365, 190, 75, "JSON, HTML, and PDF reports", "gray"),
            n("controls", 235, 530, 855, 62, "RBAC | revocable sessions | request IDs | rate limits | metrics | audit events | environment-driven secrets", "gray", "pill"),
        ],
        [
            ("analyst", "web", "HTTPS", False),
            ("web", "api", "API", False),
            ("telemetry", "api", "upload", False),
            ("intel", "api", "enrich", False),
            ("api", "pg", "SQL", False),
            ("api", "neo", "graph", False),
            ("api", "es", "search", False),
            ("api", "redis", "cache/job", False),
            ("redis", "worker", "queue", False),
            ("worker", "pg", "persist", False),
            ("worker", "es", "index", False),
            ("api", "reports", "generate", False),
            ("api", "controls", "govern", True),
        ],
        None,
        "Standalone development mode uses SQLite and database-backed fallbacks; this diagram represents the Docker-first prototype topology.",
    ),
]


def build_contact_sheet() -> None:
    thumbs = []
    for slug, *_ in FIGURES:
        image = Image.open(HERE / f"{slug}.png").convert("RGB")
        image.thumbnail((760, 440), Image.Resampling.LANCZOS)
        thumbs.append((slug, image.copy()))

    columns = 3
    rows = (len(thumbs) + columns - 1) // columns
    sheet = Image.new("RGB", (2400, 105 + rows * 475), "#EEF3F7")
    draw = ImageDraw.Draw(sheet)
    font_path = Path("C:/Windows/Fonts/arialbd.ttf")
    title_font = ImageFont.truetype(str(font_path), 34) if font_path.exists() else ImageFont.load_default()
    label_font = ImageFont.truetype(str(font_path), 18) if font_path.exists() else ImageFont.load_default()
    draw.text((50, 28), "CyberHunter research-paper figure set", fill="#16324F", font=title_font)

    labels = [
        "System framework",
        "End-to-end working flow",
        "Implemented functionality",
        "Functional verification results",
        "Telemetry ingestion pipeline",
        "Detection-to-investigation flow",
        "Threat-hunting graph",
        "Evidence lifecycle",
        "AI assistant governance",
        "Deployment architecture",
    ]
    positions = [(30 + (index % columns) * 790, 90 + (index // columns) * 475) for index in range(len(thumbs))]
    for (_, image), label, (x, y) in zip(thumbs, labels, positions):
        draw.rounded_rectangle((x, y, x + 760, y + 440), radius=18, fill="white", outline="#C7D4DF", width=2)
        px = x + (760 - image.width) // 2
        py = y + 10 + (390 - image.height) // 2
        sheet.paste(image, (px, py))
        draw.text((x + 22, y + 407), label, fill="#16324F", font=label_font)

    sheet.save(HERE / "article_figures_contact_sheet.png", dpi=(200, 200), optimize=True)


def main() -> None:
    for figure in FIGURES:
        bf.render(*figure)

    rows = [
        ("article_fig01_system_framework", "CyberHunter system framework", "Framework / architecture"),
        ("article_fig02_working_flow", "CyberHunter end-to-end working flow", "Working flow"),
        ("article_fig03_implemented_functionality", "Implemented CyberHunter functionality", "Functionality"),
        ("article_fig04_functional_verification_results", "Functional verification results", "Executed results"),
        ("article_fig05_telemetry_ingestion_pipeline", "Telemetry ingestion and integrity pipeline", "Ingestion functionality"),
        ("article_fig06_detection_investigation_flow", "Detection-to-investigation functionality", "Detection workflow"),
        ("article_fig07_threat_hunting_graph", "Threat-hunting knowledge graph", "Graph framework"),
        ("article_fig08_evidence_lifecycle", "Immutable evidence lifecycle and chain of custody", "Evidence lifecycle"),
        ("article_fig09_assistant_governance", "Evidence-cited AI assistant governance", "Assistant governance"),
        ("article_fig10_deployment_architecture", "CyberHunter prototype deployment architecture", "Deployment framework"),
    ]
    with (HERE / "figure_manifest.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["slug", "title", "paper_role", "formats"])
        for slug, title, role in rows:
            writer.writerow([slug, title, role, "PNG; SVG; PDF"])
    build_contact_sheet()
    print(f"Generated {len(FIGURES)} article figures in PNG, SVG, and PDF at {HERE}")


if __name__ == "__main__":
    main()
