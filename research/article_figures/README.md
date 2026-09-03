# CyberHunter Article Figures

This folder contains ten publication-ready figures in three formats:

- PNG: 2400 × 1400 pixels at 300 dpi for Word and general submission systems.
- SVG: editable vector source for Inkscape, Illustrator, or direct web use.
- PDF: vector output for LaTeX and print workflows.

## Suggested captions

1. **CyberHunter system framework.** Heterogeneous telemetry and cyber-threat intelligence are validated and normalized into an immutable evidence ledger. Detection, graph, intelligence, search, and assistant services operate as traceable analytical projections, while analyst review governs decisions and defensive actions.

2. **CyberHunter end-to-end working flow.** Telemetry upload initiates validation, parsing, normalization, immutable evidence creation, detection, graph enrichment, and evidence-cited explanation. Invalid records follow a diagnostic path, and every decision is recorded in the audit trail.

3. **Implemented CyberHunter functionality.** Repository-grounded capabilities include identity and access control, case and evidence management, plugin ingestion, detection and correlation, knowledge-graph hunting, IOC and ATT&CK enrichment, evidence-cited assistance, search, reporting, metrics, and enterprise operations.

4. **Functional verification results.** The current backend test suite passed 17 of 17 tests in 19.47 seconds on 4 August 2026. This verifies API/interface and operational behavior under test fixtures; it does not establish detection accuracy, calibration, scalability, or analyst effectiveness.

5. **Telemetry ingestion and integrity pipeline.** Heterogeneous records are stored as durable jobs, checked using SHA-256, processed by source-specific plugins, normalized, fingerprinted, and committed as immutable evidence. Invalid records follow an explicit diagnostic path.

6. **Detection-to-investigation functionality.** Behavior, rule, and correlation signals are deduplicated and converted into evidence-linked risk, timeline, observation, investigation, and case artifacts under deterministic guardrails.

7. **Threat-hunting knowledge graph.** Typed operational entities are connected to versioned evidence, investigations, ATT&CK techniques, and candidate campaign groups while analytical hypotheses remain distinguishable from observed facts.

8. **Immutable evidence lifecycle and chain of custody.** Collection, hashing, retrieval, review, correction, supersession, and auditing are represented as a version-preserving lifecycle in which existing evidence is never edited in place.

9. **Evidence-cited AI assistant governance.** Case context and historical similarity support evidence-cited summaries and recommendations; uncertainty is exposed and any defensive workflow requires analyst authorization.

10. **CyberHunter prototype deployment architecture.** The Docker-first topology separates the React/Nginx console, FastAPI service, background worker, PostgreSQL ledger, Neo4j graph, Elasticsearch retrieval, Redis coordination, plugins, and reports.

## Rebuild

From the repository root, run:

```powershell
& backend\.venv\Scripts\python.exe research\article_figures\build_article_figures.py
```

The results figure should be updated whenever the test suite or execution evidence changes.
