# CyberHunter Enterprise Platform Redesign

**CTO architecture decision record and delivery blueprint**  
**Baseline reviewed:** repository and launch-gate evidence dated 2026-07-30  
**Target:** production-grade, vendor-neutral clinical cyber incident workbench and evidence platform  
**Decision:** do not deploy the current build in a hospital. Build toward a read-only design-partner pilot, then pass independent enterprise launch gates.

---

## 1. Technical summary and decision

CyberHunter should not try to become another endpoint agent, full SIEM, XDR, or autonomous response platform. Its credible enterprise position is narrower:

> A vendor-neutral, evidence-custody and clinical-context platform that helps hospital security, biomedical engineering, privacy, and incident-response teams reconstruct incidents safely across existing SIEM, EDR, NDR, identity, network, and clinical systems.

The current FastAPI, React, PostgreSQL, Elasticsearch, Neo4j, and Redis prototype contains useful case and evidence concepts. The launch-gate review nevertheless establishes that the implementation is not production-safe: it has no tenant isolation, no clinical-safety boundary, no enterprise identity plane, no durable acknowledged stream, no WORM evidence store, no healthcare integration, shallow tests, heuristic detections, no real AI, and no operational proof.

The redesign makes five non-negotiable choices:

1. **Passive-first hospital operation.** No scanning or containment of clinical systems by default. Any future action is allowlisted, simulated, human-approved, auditable, and reversible.
2. **Evidence and control planes are separate.** PostgreSQL owns transactional workflow metadata; an S3-compatible WORM store owns raw evidence; the event stream owns replay; OpenSearch and the graph are rebuildable projections.
3. **Tenant isolation is enforced in depth.** Tenant identity is carried through tokens, messages, database rows, encryption context, indexes, object prefixes, caches, logs, and tests.
4. **Deterministic detection precedes AI.** Versioned parsers, rules, tests, replay, and provenance are required before a constrained copilot is introduced.
5. **Logical microservices, staged physical extraction.** The first production-shaped release is a modular control plane plus separate data-plane workers. It becomes a distributed service estate only where scaling, fault isolation, or team ownership proves the need.

### Target program outcomes

| Outcome | Enterprise acceptance target |
|---|---|
| Tenant isolation | Zero cross-tenant disclosures in automated negative tests, manual assessment, and independent penetration test |
| Ingestion durability | No silent loss in crash, redelivery, network-partition, and replay tests; all loss/quarantine states visible |
| Evidence custody | Every export independently verifies its manifest, signature, object version, and hash chain |
| Pilot safety | No active clinical-system action; clinical risk assessment and biomed/vendor approval completed |
| Availability | Service SLO 99.9% for control plane during supported hours; tested RPO ≤15 minutes and RTO ≤4 hours |
| Detection quality | Versioned corpus produces repeatable expected results; false positives and coverage are measured per source and asset class |
| AI grounding | Every sampled factual copilot claim cites permitted evidence or the system abstains |
| Supply chain | Every release has SBOM, provenance, signatures, scans, migration evidence, and a reversible deployment record |

---

## Baseline scores show healthcare, scale, and market readiness are the constraints

The launch-gate baseline is strongest as research and weakest where a hospital production platform must be strongest. The visual in the portable report ranks the same scores; this exact table keeps the evidence readable in Markdown and non-visual exports.

| Launch-gate dimension | Reviewed score /10 |
|---|---:|
| Research value | 6.5 |
| Innovation | 5.0 |
| Security | 4.0 |
| Technical depth | 4.0 |
| Implementation feasibility | 4.0 |
| Commercial value | 3.0 |
| Scalability | 2.5 |
| Market readiness | 1.5 |
| Healthcare readiness | 0.5 |
| Overall readiness | 3.1 |

These are expert judgments from the 2026-07-30 review, not measured KPIs. They justify sequencing tenant isolation, safety, ingestion durability, evidence custody, recovery, and validation ahead of feature expansion or AI.

---

## 2. Evidence basis and scope

This blueprint uses:

- the formal 20-item security weakness register in `launch-review/artifact.json`;
- all 20 module-level findings in that review;
- the capability boundary and verification notes in `launch-review/evidence.md`;
- the current SQLAlchemy models, FastAPI routes, Redis queue, Docker Compose topology, React application, CI workflow, and security documentation;
- the review’s recommended product boundary and 12-month conditional pilot path.

It does **not** treat current test success, architecture diagrams, research claims, or feature names as production evidence. Customer demand, clinical safety, legal compliance, detection efficacy, performance, recovery, and analyst benefit still require measured validation.

### Planning assumptions

- Estimates are calendar time when the named roles work in parallel; person-days are approximate.
- Core build team: 12–16 full-time people, plus part-time hospital stakeholders and independent assessors.
- A hospital provides an approved test environment, representative redacted telemetry, identity integration, network/biomed ownership, and change windows.
- A dedicated on-premises deployment is the default for early hospitals. Shared SaaS is gated until multi-tenant and key-isolation evidence is independent and repeatable.

---

## 3. Architecture before and after

### 3.1 Before: reviewed prototype

```mermaid
flowchart LR
    U[React browser] -->|Bearer and refresh tokens in sessionStorage| API[Single FastAPI API]
    F[Manual JSON/CSV uploads] --> API
    API --> PG[(PostgreSQL<br/>users, cases, evidence JSON,<br/>audit, upload bytes)]
    API --> R[(Redis<br/>rate limits, cache, LPUSH)]
    W[Single Python worker<br/>BRPOP] --> R
    W --> PG
    API --> ES[(Elasticsearch<br/>unsecured derived index)]
    API --> N[(Neo4j Community<br/>derived graph)]
    API --> H[Keyword rules,<br/>exact observable joins,<br/>heuristic assistant]
```

Key architectural consequences:

- work is removed from a Redis list before successful processing;
- raw payloads and evidence are mutable under a privileged database actor;
- all users, cases, caches, search documents, and graph data share one trust domain;
- heavy telemetry work and business APIs share one Python application boundary;
- no continuous collectors, schema registry, backpressure, replay, DLQ, coverage signal, or source-health plane exists;
- Elasticsearch and Neo4j can diverge from PostgreSQL without a projection SLO;
- the browser possesses bearer material accessible to injected JavaScript;
- Compose is a single-host development topology with no supplied TLS, KMS, HA, restore, or hospital zoning.

### 3.2 After: target enterprise platform

```mermaid
flowchart TB
    subgraph Sources["Hospital and enterprise sources"]
      WEF[WEF / Sysmon]
      LNX[Linux auditd / journald]
      NET[DNS / firewall / VPN / NetFlow]
      NDR[Zeek / Suricata sensors]
      EDR[EDR / identity / email / cloud APIs]
      CLIN[DICOM association / ATNA / FHIR AuditEvent<br/>metadata only]
      CMDB[CMDB / biomed inventory]
    end

    subgraph Edge["Passive collection zone"]
      COL[Signed collectors and connector gateway]
      BUF[Encrypted bounded disk buffer]
    end

    subgraph DataPlane["CyberHunter data plane"]
      ING[Ingestion gateway<br/>mTLS, quotas, idempotency]
      K[(Kafka-compatible durable stream)]
      REG[OCSF schema and parser registry]
      RAW[(S3-compatible Object Lock/WORM<br/>raw evidence + manifests)]
      NORM[Parser / normalizer workers]
      DET[Versioned detection and sequence engine]
      CORR[Correlation, timeline, and risk workers]
      DLQ[Quarantine and dead-letter workflow]
      PROJ[Idempotent projectors]
    end

    subgraph ControlPlane["CyberHunter control plane"]
      EDGE[WAF / gateway / BFF]
      IDP[Hospital IdP<br/>OIDC/SAML + MFA]
      POLICY[Tenant and policy enforcement]
      CASE[Case and evidence catalog]
      ASSET[Asset and clinical context]
      INTEL[Threat intelligence]
      RESP[Response approval gateway]
      AI[Case-scoped copilot]
      UI[React analyst console]
    end

    subgraph Stores["Authoritative and derived stores"]
      PG[(PostgreSQL HA + RLS<br/>system of record + outbox)]
      OS[(OpenSearch<br/>tenant-scoped event projection)]
      GRAPH[(Optional graph projection)]
      LEDGER[(External append-only audit ledger)]
      OBJ[(Backup and archive object storage)]
    end

    subgraph Platform["Cross-cutting platform"]
      KMS[KMS/HSM and secrets]
      OTEL[OpenTelemetry]
      OBS[Prometheus / Grafana / Loki / Tempo]
      GITOPS[Signed GitOps delivery and policy]
    end

    Sources --> COL --> BUF --> ING --> K
    K --> RAW
    K --> NORM
    REG --> NORM
    NORM --> K
    NORM --> DLQ
    K --> DET --> K
    K --> CORR --> K
    K --> PROJ
    PROJ --> OS
    PROJ --> GRAPH
    PROJ --> PG
    IDP --> EDGE --> POLICY
    UI --> EDGE
    POLICY --> CASE --> PG
    POLICY --> ASSET --> PG
    POLICY --> INTEL --> PG
    POLICY --> RESP --> PG
    POLICY --> AI
    AI --> OS
    AI --> PG
    CASE --> RAW
    PG --> LEDGER
    PG --> OBJ
    KMS -.encryption and identity.-> DataPlane
    KMS -.encryption and identity.-> ControlPlane
    OTEL -.telemetry.-> DataPlane
    OTEL -.telemetry.-> ControlPlane
    OTEL --> OBS
    GITOPS -.declared state.-> DataPlane
    GITOPS -.declared state.-> ControlPlane
```

### 3.3 Authority and consistency rules

| Data | Authoritative location | Derived locations | Recovery rule |
|---|---|---|---|
| Tenant, identity mapping, policy, asset, case, workflow | PostgreSQL | cache, OpenSearch, graph | Restore PostgreSQL, replay outbox, rebuild projections |
| Raw telemetry/evidence | WORM object storage | normalized event projection | Verify signed manifest, then replay |
| Ordered processing history | durable stream within retention window | consumer checkpoints | Reset consumer to a known offset and reprocess idempotently |
| Normalized searchable events | object archive plus stream during hot window | OpenSearch | Rebuild by time/tenant/source partition |
| Graph | none; it is a projection | graph store | Delete and rebuild from authoritative objects/events |
| Audit proof | external append-only ledger and WORM audit archive | PostgreSQL query metadata, SIEM | Verify chain/signature; database copy is not sole proof |
| AI output | PostgreSQL AI run metadata and citations | report/export | Recreate only with versioned prompt/model/corpus; never overwrite prior run |

End-to-end processing is **at least once with idempotent sinks**, not a vague “exactly once” claim. Every event has a stable `event_id`, `tenant_id`, source sequence/cursor, parser version, schema version, raw object reference, and content hash.

---

## 4. Recommendation catalog

Each recommendation below includes the required reason, before/after architecture, technology, open-source accelerators, effort, roles, risks, deliverables, and acceptance criteria.

### R01 — Narrow the product and establish the clinical-safety boundary

- **Why necessary:** The review found no healthcare code or clinical risk model. Collection, scanning, or response could disrupt care or expose PHI, and unsupported XDR/AI/attribution claims create trust and liability risk.
- **Before → after:** Generic investigation prototype with active-response language → passive, read-only clinical incident workbench with documented intended use, prohibited use, PHI minimization, clinical hazard log, biomed/vendor approvals, and an explicit unknown state.
- **Technologies/frameworks:** NIST CSF 2.0, NIST SP 800-61, HHS Healthcare CPG mapping, ISO 14971-style risk vocabulary where useful, privacy threat modeling, DICOM/IHE/FHIR audit metadata contracts.
- **Open-source accelerators:** OWASP Threat Dragon, pytm, OpenControl, Backstage TechDocs, Mermaid.
- **Effort:** 4–6 weeks; 30–45 person-days, then continuous governance.
- **Roles:** Product manager, principal architect, healthcare security lead, clinical safety/biomed representative, privacy counsel, SOC lead.
- **Risks and mitigation:** Stakeholders may push for visible automated containment. Make read-only operation a technical feature flag and contract term; require safety-board approval for each action class.
- **Deliverables and acceptance:** Intended-use statement, prohibited-use list, clinical data-flow, hazard register, RACI, PHI minimization standard, approved pilot boundary. Acceptance requires CISO, privacy, biomed, and clinical-safety signatures and zero autonomous clinical actions in tabletop testing.

### R02 — Enforce tenant isolation and fine-grained authorization

- **Why necessary:** The current schema has no organization or tenant key. Shared users, cases, evidence, indexes, graph, caches, and queues make cross-customer disclosure a P0 risk.
- **Before → after:** Installation-wide RBAC only → organization/site/tenant hierarchy; tenant on every subject, row, object, message, index, cache key, trace, and encryption context; PostgreSQL RLS plus policy-as-code and negative isolation tests.
- **Technologies/frameworks:** PostgreSQL RLS, composite tenant foreign keys, OAuth claims, ABAC/ReBAC for case memberships, OPA policy decisions, per-tenant object prefixes and aliases.
- **Open-source accelerators:** Open Policy Agent, Regal, pytest, Schemathesis, Testcontainers.
- **Effort:** 8–12 weeks; 90–130 person-days.
- **Roles:** Security architect, two backend engineers, database engineer, QA/security automation engineer, SRE.
- **Risks and mitigation:** Missed tenant filters in a projection or background job. Deny by default, set database tenant context transactionally, use RLS even for application mistakes, ban unscoped repositories, and run cross-tenant mutation/search/export tests in CI.
- **Deliverables and acceptance:** Tenant model, migrations, RLS policies, policy bundle, scoped Kafka ACL/topic strategy, object/index/cache conventions, isolation test suite. Acceptance: zero cross-tenant reads/writes across REST, async jobs, exports, search, graph, cache, backup restore, and support tooling.

### R03 — Replace local authentication with an enterprise identity and secure session plane

- **Why necessary:** No OIDC/SAML, MFA, SCIM, conditional access, or PAM exists; browser tokens in `sessionStorage` are XSS-readable; refresh rotation lacks transactional token-family reuse detection.
- **Before → after:** Local email/password bearer tokens in browser storage → hospital IdP federation through a BFF, short server-side sessions in `Secure`, `HttpOnly`, `SameSite` cookies, CSRF binding, phishing-resistant MFA at the IdP, SCIM/JIT lifecycle, token-family replay detection, and privileged access workflow.
- **Technologies/frameworks:** OIDC Authorization Code + PKCE, SAML broker where required, SCIM 2.0, WebAuthn/FIDO2, session-bound BFF, CSP, CSRF tokens, conditional access claims.
- **Open-source accelerators:** Keycloak for lab/broker deployments, oauth2-proxy where appropriate, OWASP ASVS test cases, ZAP.
- **Effort:** 6–10 weeks; 65–100 person-days.
- **Roles:** Identity engineer, backend engineer, frontend engineer, security engineer, hospital IAM administrator, QA.
- **Risks and mitigation:** IdP outage or inconsistent group mappings. Cache only bounded authorization context, provide tested break-glass accounts stored in PAM, validate group-to-role mappings, and fail closed for privileged changes.
- **Deliverables and acceptance:** IdP integration guide, BFF endpoints, cookie/session design, SCIM/JIT mapping, break-glass runbook, race/reuse tests. Acceptance: no bearer/refresh token readable by JavaScript, MFA enforced for privileged roles, refresh reuse revokes the family, and IdP disablement terminates access within the agreed SLA.

### R04 — Build continuous, durable, observable ingestion

- **Why necessary:** Manual uploads and Redis `LPUSH/BRPOP` can lose work after dequeue, have no acknowledgements, replay, backpressure, source coverage, or collector fleet health.
- **Before → after:** API upload → Redis list → single worker → database → mTLS collectors and API connectors → ingestion gateway → replicated durable stream → independent consumers, retries, DLQ/quarantine, replay, and coverage SLOs.
- **Technologies/frameworks:** Kafka-compatible log with replication factor 3, `acks=all`, minimum in-sync replicas, idempotent producers, bounded local collector spool, consumer groups, schema IDs, stable event IDs, cursor checkpoints.
- **Open-source accelerators:** Apache Kafka, Strimzi, Vector or Fluent Bit, Winlogbeat/WEF tooling, Apache NiFi for selected batch integrations, Apicurio Registry.
- **Effort:** 8–12 weeks for core; 4–8 weeks per major connector family; 120–180 person-days initially.
- **Roles:** Streaming/data engineers, integrations engineers, SRE, security engineer, QA/performance engineer.
- **Risks and mitigation:** Kafka operational complexity and duplicate delivery. Use a supported operator, explicit topic SLOs, idempotent sinks, deterministic event IDs, capacity tests, and no claim of end-to-end exactly-once semantics.
- **Deliverables and acceptance:** Ingestion gateway, collector enrollment, topic catalog, spool/replay, connector SDK, DLQ UI, source-health dashboard. Acceptance: kill/restart/network tests show no silent loss, duplicates are harmless, backlog is visible, and source gaps alert within the source-specific threshold.

### R05 — Adopt a versioned OCSF normalization and event-time contract

- **Why necessary:** Sparse JSON permits schema drift, timestamp ambiguity, duplicate events, malformed payloads, overwritten observables, and unstable detection inputs.
- **Before → after:** Parser-specific dictionaries stored as evidence JSON → immutable raw record plus a pinned OCSF profile, typed entities, parser/schema version, event and ingest time, clock offset, normalization confidence, source trust, and quarantine reason.
- **Technologies/frameworks:** OCSF profile pinned per release, JSON Schema/Avro/Protobuf contracts, RFC 3339 UTC timestamps, event-time watermarks, canonical hashing, Unicode normalization, parser compatibility policy.
- **Open-source accelerators:** OCSF schema and validator, Apicurio Registry, Pydantic, Hypothesis, libFuzzer/Atheris, jq.
- **Effort:** 8–14 weeks for canonical model and six existing parsers; 80–140 person-days.
- **Roles:** Data architect, parser engineers, detection engineer, QA/fuzz engineer, domain SME.
- **Risks and mitigation:** Over-customizing OCSF or losing vendor fields. Keep raw immutable, use namespaced extensions with governance, publish field-coverage reports, and version breaking mappings.
- **Deliverables and acceptance:** Canonical profile, parser SDK, conformance tests, mapping catalog, quarantine taxonomy, clock-quality fields. Acceptance: ≥99.9% of valid test-corpus records conform; malformed/adversarial input cannot crash workers; every normalized event resolves to its raw object and parser version.

### R06 — Create regulator-grade evidence custody, retention, and legal hold

- **Why necessary:** SHA-256 fields inside the same mutable PostgreSQL trust domain do not prove immutability. There is no raw WORM store, external ledger, legal hold, retention, verified deletion, or independent export verification.
- **Before → after:** Evidence JSON and upload bytes in PostgreSQL → content-addressed objects in encrypted Object Lock/WORM storage; signed Merkle/hash-chain manifests; object versions; independent audit anchoring; policy-based retention, legal holds, export packages, and verification CLI.
- **Technologies/frameworks:** S3 Object Lock compliance/governance modes, envelope encryption, KMS/HSM signing keys, RFC 3161 timestamping where required, Parquet for normalized archives, retention-by-data-class.
- **Open-source accelerators:** Ceph RGW or MinIO for approved environments, immudb for an independent append-only ledger, Sigstore Cosign libraries, OpenTimestamps where policy permits.
- **Effort:** 10–16 weeks; 110–170 person-days.
- **Roles:** Security architect, storage engineer, backend engineer, privacy/legal records specialist, QA, SRE.
- **Risks and mitigation:** Object-lock misconfiguration can make data undeletable or fail preservation. Separate pilot and legal-retention buckets, require two-person policy changes, test holds and expiry, and use cryptographic erasure only where legally appropriate.
- **Deliverables and acceptance:** Custody service, key hierarchy, retention engine, hold workflow, signed export format, verifier CLI, recovery procedure. Acceptance: privileged database edits cannot alter raw evidence undetected; 100% of sampled exports verify offline; holds prevent expiry; deletion and expiry produce auditable proofs.

### R07 — Establish a detection-content engineering lifecycle

- **Why necessary:** Keyword/sub-string rules with fixed weights are easy to evade or poison, the ATT&CK mapping is illustrative, and ungoverned content changes can silently alter operations.
- **Before → after:** Hard-coded rules executed on request → signed, versioned detection-as-code; structured field predicates; sequence and temporal rules; suppressions/exceptions; staged simulation; corpus tests; canary rollout; rollback; efficacy telemetry.
- **Technologies/frameworks:** Sigma-compatible rule authoring with a CyberHunter intermediate representation, event-time windows, rule packages, ATT&CK version pinning, Git review, semantic versioning.
- **Open-source accelerators:** SigmaHQ, pySigma, MITRE CTI, Atomic Red Team, MITRE Caldera in an isolated lab, Chainsaw for Windows evidence testing.
- **Effort:** 12–16 weeks for engine and lifecycle; 6–12 months for useful hospital content; 140–220 person-days initially.
- **Roles:** Detection engineers, streaming engineer, threat researcher, red/purple team, QA, clinical system SMEs.
- **Risks and mitigation:** False confidence from synthetic tests and rule-volume vanity metrics. Require hospital-representative replay, per-rule precision/volume, source prerequisites, shadow/canary mode, expiry/owner metadata, and analyst feedback.
- **Deliverables and acceptance:** Rule repository, compiler, content CI, test corpus, promotion workflow, ATT&CK evidence mapping, coverage dashboard. Acceptance: deterministic replay, reproducible expected findings, rollback in one release cycle, and no rule promoted without owner, tests, prerequisites, and false-positive baseline.

### R08 — Rebuild correlation, timeline reconstruction, and risk prioritization

- **Why necessary:** Exact observable equality over-links common infrastructure, under-links changing infrastructure, loses multi-values, ignores time/source quality, and produces a cosmetic 0–100 risk score. Sorting timestamps is not causal reconstruction.
- **Before → after:** Merged dictionaries and fixed weights → typed entities and aliases; bounded temporal joins; provenance-preserving edges; clock uncertainty and gaps; ranked hypotheses with counter-evidence; separate evidence confidence, threat likelihood, exposure, and clinical impact.
- **Technologies/frameworks:** Entity resolution rules, event-time stream processing, Bayesian/logistic calibration only after labeled data, explainable score components, monotonic constraints, feedback and drift analysis.
- **Open-source accelerators:** Apache Flink for enterprise windows, Polars/DuckDB for offline replay, NetworkX for validation, scikit-learn for calibrated baselines.
- **Effort:** 12–20 weeks; 150–230 person-days, followed by validation.
- **Roles:** Detection/data engineers, applied scientist, threat hunter, biomed/asset SME, QA, UX researcher.
- **Risks and mitigation:** Probabilistic scores may be mistaken for truth. Label each component, expose uncertainty/gaps, retain deterministic inputs, calibrate only on valid outcomes, and preserve an “unknown” state.
- **Deliverables and acceptance:** Entity model, correlation rules, timeline uncertainty model, explainable prioritization service, feedback loop, calibration report. Acceptance: no hidden score component; common indicators are down-weighted; clock-skew fixtures behave predictably; analysts can see supporting and contradicting evidence.

### R09 — Build a governed threat-intelligence workflow

- **Why necessary:** The current local heuristic enrichment has no trusted feeds, source reliability, confidence, expiry, markings, sharing policy, or revocation workflow.
- **Before → after:** Regex IOC extraction plus local plugin → feed onboarding and trust review; signed transport where available; STIX/TAXII/MISP ingestion; deduplication; normalization; marking enforcement; confidence/decay; sightings; analyst validation; detection promotion; expiry/revocation.
- **Technologies/frameworks:** STIX 2.1, TAXII 2.1, TLP markings, source reliability matrix, observable canonicalization, per-tenant sharing policy.
- **Open-source accelerators:** MISP, OpenCTI, PyMISP, TAXII clients, stix2 Python library, MISP warninglists/taxonomies/galaxies.
- **Effort:** 8–12 weeks for platform and two feeds; 20–40 person-days per specialized feed.
- **Roles:** Threat intelligence analyst, backend/integration engineer, detection engineer, privacy/legal reviewer, QA.
- **Risks and mitigation:** Poisoned or low-quality feeds generate noise or disclosure. Quarantine new feeds, assign trust tiers, never promote directly to blocking, enforce markings, age out data, and record provenance for every sighting.
- **Deliverables and acceptance:** Source registry, feed jobs, marking/decay policy, IOC lifecycle, sightings, analyst queue, rule-promotion flow. Acceptance: revoked/expired indicators stop influencing new detections; every IOC shows source, marking, confidence, age, and permitted use; no feed can cross tenant boundaries.

### R10 — Add hospital asset context and passive clinical integrations

- **Why necessary:** High-value clinical assets are treated like ordinary hosts, and no DICOM, IHE ATNA, HL7/FHIR, PACS/LIS/RIS/HIS, CMDB, or biomed inventory integration exists.
- **Before → after:** Host/IP strings inside uploaded events → reconciled asset identities, ownership, site/zone, vendor/model/firmware, safety class, patch/maintenance constraints, clinical service dependency, and passive clinical audit metadata.
- **Technologies/frameworks:** FHIR `AuditEvent`, IHE ATNA audit messages, DICOM association/audit metadata, CMDB APIs, DHCP/DNS/NAC reconciliation, data minimization and tokenization.
- **Open-source accelerators:** HAPI FHIR, Orthanc in the isolated integration lab, OpenNMS or NetBox for inventory patterns, Mirth Connect/NextGen Connect where hospital-approved.
- **Effort:** 12–24 weeks plus hospital/vendor validation; 180–300 person-days.
- **Roles:** Healthcare integration engineers, biomed engineer, clinical app owners, privacy engineer, data engineer, QA/security.
- **Risks and mitigation:** Payload/pixel capture, device disruption, identity collisions, unsupported vendor interfaces. Collect metadata only, use passive taps/read-only APIs, test with simulators, require vendor/biomed approval, and maintain manual override with provenance.
- **Deliverables and acceptance:** Clinical asset schema, reconciliation service, connector set, PHI classification, data-flow review, lab safety results. Acceptance: ≥95% of pilot critical assets mapped to owner and zone; no DICOM pixels/clinical payloads retained; connector load and failure modes receive written approval.

### R11 — Introduce a constrained, evidence-citing AI copilot only after the substrate is trusted

- **Why necessary:** The present assistant is deterministic templates, not AI. A naïve LLM would add prompt injection, poisoning, PHI leakage, hallucination, and unsafe tool-call risk.
- **Before → after:** Authoritative-sounding heuristics and “Attack DNA” claims → clearly labeled copilot for case summary, query drafting, report drafting, next-question suggestions, and approved runbook retrieval; ACLs enforced before retrieval; citations and abstention required; no direct response credentials.
- **Technologies/frameworks:** Case-scoped RAG, hybrid lexical/vector retrieval, reranking, structured outputs, prompt/model/corpus versioning, private inference or contractually approved zero-retention endpoint, human approval gateway.
- **Open-source accelerators:** vLLM, Hugging Face Text Embeddings Inference, pgvector or OpenSearch vectors, promptfoo, garak, Giskard, OpenTelemetry GenAI conventions where mature.
- **Effort:** 10–16 weeks after R02/R05/R06; 120–180 person-days plus recurring evaluation.
- **Roles:** ML engineer, security engineer, backend engineer, detection SME, privacy officer, evaluation QA, SOC analysts.
- **Risks and mitigation:** Injection, leakage, ungrounded claims, model/license drift. Treat telemetry as data not instructions, isolate inference egress, prefilter by ACL, validate outputs, freeze evaluation sets, pin model licenses/versions, and force abstention below evidence thresholds.
- **Deliverables and acceptance:** Model card, threat model, retrieval ACL tests, prompt registry, evaluation harness, citation UI, incident switch-off. Acceptance: 100% of sampled factual claims link to permitted evidence or abstain; zero cross-tenant retrieval; no tool executes without a separately authorized human approval.

### R12 — Keep attribution as ranked hypotheses, not actor identity claims

- **Why necessary:** Shared infrastructure, commodity tools, false flags, and deliberate deception make current similarity heuristics incapable of establishing attribution.
- **Before → after:** “Attack DNA” similarity presented as attacker inference → campaign similarity and ranked hypotheses with provenance, confidence definition, counter-evidence, alternative explanations, review state, and explicit “unknown.”
- **Technologies/frameworks:** Structured analytic techniques, evidence-weight rubric, competing-hypotheses workflow, STIX relationships, reviewer sign-off.
- **Open-source accelerators:** MISP galaxies, OpenCTI knowledge objects, Jupyter/DuckDB for reproducible analyst notebooks.
- **Effort:** 4–8 weeks; 35–60 person-days.
- **Roles:** Threat intelligence lead, UX designer, backend engineer, legal/communications reviewer, QA.
- **Risks and mitigation:** Customers may still over-interpret scores. Remove actor labels from alerts, require a narrative caveat, show counter-evidence first-class, and restrict external reporting to approved reviewers.
- **Deliverables and acceptance:** Renamed UI/API, hypothesis schema, evidence rubric, report language standard. Acceptance: no endpoint or report asserts actor identity from similarity; every hypothesis has evidence, counter-evidence, confidence rationale, and unknown option.

### R13 — Govern search, graph, and all derived-store consistency

- **Why necessary:** PostgreSQL, Elasticsearch, and Neo4j can disagree; index lag, completeness, lifecycle, and graph value are unmeasured; database search fallback is not an event-lake design.
- **Before → after:** Ad hoc writes/sync endpoints → transactional outbox/CDC; idempotent projectors; tenant-specific aliases/filters; projection checkpoints; lag/completeness SLOs; reconciliation; automated rebuild. Graph remains optional and non-authoritative.
- **Technologies/frameworks:** PostgreSQL outbox, Debezium where CDC is justified, OpenSearch index lifecycle, projection versioning, blue/green reindex, typed temporal graph edges.
- **Open-source accelerators:** Debezium, OpenSearch, Kafka Connect, Apache AGE or NetworkX for alternatives/validation, pg_repack.
- **Effort:** 8–12 weeks; 90–140 person-days.
- **Roles:** Backend/data engineers, search engineer, SRE, QA, analyst UX representative.
- **Risks and mitigation:** Dual-write bugs and expensive rebuilds. Ban request-path dual writes, measure checkpoint lag, maintain archived normalized events, test rebuild duration, and degrade by showing stale/unavailable state rather than silently falling back.
- **Deliverables and acceptance:** Outbox, projector framework, index templates, checkpoint/reconciliation jobs, graph rebuild tool, status UX. Acceptance: projection completeness ≥99.99% within SLO; simulated corruption is detected; a tenant/time-range projection rebuild completes within the published capacity limit.

### R14 — Build HA, backup, disaster recovery, and capacity evidence

- **Why necessary:** Single-host Compose and unreplicated state cannot support uptime or recovery commitments. Storage, throughput, latency, concurrency, and cost are unmeasured.
- **Before → after:** One instance of each component → two or more stateless instances, three failure-domain stateful nodes where required, PostgreSQL HA, replicated stream/object/search, immutable backups, dependency-aware restore, tested failover, published capacity envelope.
- **Technologies/frameworks:** Kubernetes/OpenShift/RKE2 when hospital operations support it; otherwise hardened HA VMs; Patroni/PostgreSQL, PgBouncer, Kafka replication, object replication, OpenSearch shard/replica policy, Velero plus storage-native backups.
- **Open-source accelerators:** Patroni, pgBackRest, Strimzi, Velero, LitmusChaos or Chaos Mesh, k6, Locust, Toxiproxy.
- **Effort:** 12–18 weeks; 150–230 person-days plus quarterly exercises.
- **Roles:** SRE lead, platform engineers, database/search engineers, security engineer, QA/performance engineer, hospital infrastructure/BCP owners.
- **Risks and mitigation:** “HA” labels without stateful failover or recoverability. Define component failure matrix, restore order, quorum behavior, data-loss budget, and run full black-start exercises.
- **Deliverables and acceptance:** SLOs, capacity model, HA profiles, backup catalog, DR runbook, restore/failover reports. Acceptance: independent exercise proves RPO ≤15 minutes and RTO ≤4 hours; 2× forecast load passes soak; no single stateless node or worker causes outage or data loss.

### R15 — Harden cryptography, service trust, rate limiting, and independent audit

- **Why necessary:** There is no KMS/envelope design or supplied TLS; rate limiting fails open with Redis; audit reads/admin actions are incomplete and co-resident.
- **Before → after:** Shared secrets, proxy-dependent TLS, Redis-only limits, mutation-focused database audit → TLS everywhere, workload identity/mTLS, envelope encryption and per-tenant key context, fail-closed sensitive limits with local fallback, comprehensive audit taxonomy, external append-only sink, break-glass controls.
- **Technologies/frameworks:** TLS 1.2/1.3 policy, SPIFFE workload IDs, KMS/HSM, key rotation, cryptographic inventory, OPA, tamper-evident audit chains, W3C trace context without sensitive baggage.
- **Open-source accelerators:** SPIRE, cert-manager, OpenBao for non-production/approved secret management, Envoy, immudb, Coraza WAF, Falco/Tetragon.
- **Effort:** 10–16 weeks; 120–180 person-days.
- **Roles:** Product security architect, platform/SRE, backend engineer, cryptography/KMS administrator, SOC engineer, QA/chaos engineer.
- **Risks and mitigation:** Certificate/key outages and high-cardinality audit overload. Automate renewal with expiry alerts, use staged key rotation, dual-key decrypt windows, bounded audit schemas, and protected break-glass procedures.
- **Deliverables and acceptance:** PKI/KMS design, mTLS policy, key inventory/rotation, resilient limits, audit event catalog, external sink, chaos tests. Acceptance: plaintext service paths are rejected; sensitive endpoints remain bounded during Redis failure; sampled reads/exports/admin changes appear in the independent ledger; key rotation completes without data loss.

### R16 — Establish a secure software supply chain and release provenance

- **Why necessary:** The reviewed repository has zero commits and untracked files; dependencies/images are not fully pinned; the dependency audit was not independently completed; CI does not sign or promote release artifacts.
- **Before → after:** Mutable workspace and build-only CI → protected source history, reviewed changes, locked dependencies and image digests, SBOM, SAST/SCA/secrets/IaC/container scans, hermetic builds, provenance, signed artifacts, promotion by digest, rollback and vulnerability-response SLA.
- **Technologies/frameworks:** trunk-based or short-lived branch policy, conventional releases, SLSA-aligned provenance, OCI artifacts, GitOps, admission verification.
- **Open-source accelerators:** Renovate, Syft, Grype, Trivy, Gitleaks, Semgrep, Checkov, Cosign, in-toto, Dependency-Track, DefectDojo, Kyverno.
- **Effort:** 6–10 weeks; 70–110 person-days, then continuous.
- **Roles:** DevSecOps lead, platform engineer, security engineer, release manager, engineering leads.
- **Risks and mitigation:** Scanner noise or emergency bypass becoming normal. Define severity/SLA policy, curated suppressions with expiry, two-person break-glass releases, and post-incident review.
- **Deliverables and acceptance:** initialized protected repository, CODEOWNERS, lockfiles/digests, CI gates, SBOM/provenance/signatures, artifact registry, GitOps environments, rollback drill. Acceptance: unsigned images are denied; every deployed digest traces to reviewed source and test evidence; no unresolved critical/high issue crosses the release policy.

### R17 — Refactor the analyst console and create a frontend quality program

- **Why necessary:** A roughly 1,700-line dashboard and absent frontend tests create regression, accessibility, performance, and high-density workflow risk.
- **Before → after:** Single demo-oriented page → feature/domain modules for cases, evidence, detections, assets, intelligence, administration, and copilot; BFF session; bulk triage; saved views; role-specific workspaces; accessible, observable UI.
- **Technologies/frameworks:** React and TypeScript retained, route-level code splitting, React Query, design tokens, WCAG 2.2 AA target, error boundaries, performance budgets.
- **Open-source accelerators:** Vitest, React Testing Library, MSW, Playwright, axe-core, Storybook, Lighthouse CI, Sentry-compatible OpenTelemetry error capture.
- **Effort:** 10–16 weeks; 120–180 person-days.
- **Roles:** Frontend lead, two frontend engineers, product designer, accessibility QA, SOC analysts, backend API engineer.
- **Risks and mitigation:** Rewrite delays and analyst-hostile abstraction. Refactor vertical slices behind feature flags, run workflow observation sessions, keep API contracts stable, and measure task time/error rate.
- **Deliverables and acceptance:** feature architecture, component library, test harness, critical-path E2E suite, accessibility report, bulk triage/saved views. Acceptance: WCAG AA automated/manual checks pass for critical flows; no critical E2E regression; performance budget and analyst task-time targets are met.

### R18 — Add full-stack observability and SRE operating controls

- **Why necessary:** Current metrics do not prove source coverage, event loss, projection freshness, queue health, evidence verification, SLOs, or end-to-end incident operation.
- **Before → after:** API metrics and logs → standardized traces, metrics, logs, and audit signals across collectors, topics, consumers, projectors, APIs, stores, and AI; service ownership, SLOs, burn-rate alerts, runbooks, on-call and postmortems.
- **Technologies/frameworks:** OpenTelemetry semantic conventions, RED/USE methods, Prometheus SLO metrics, trace propagation, structured logs, low-cardinality tenant hashing, synthetic journeys.
- **Open-source accelerators:** OpenTelemetry Collector, Prometheus, Alertmanager, Grafana, Loki, Tempo, Pyroscope, Blackbox Exporter, OpenSearch alerting.
- **Effort:** 8–12 weeks; 80–130 person-days, then continuous.
- **Roles:** SRE, platform engineers, service owners, SOC monitoring engineer, privacy engineer.
- **Risks and mitigation:** Telemetry leaks sensitive data or becomes too expensive. Prohibit raw evidence/PHI in logs, redact at source, sample traces, cap labels, separate security audit from operational logs, and set retention/cost budgets.
- **Deliverables and acceptance:** telemetry standard, dashboards, SLOs, alerts, synthetic tests, on-call/runbooks, postmortem template. Acceptance: every critical pipeline stage exposes throughput/error/latency/saturation; a failed collector, lagging consumer, stale index, key expiry, or evidence-verification error pages the correct owner.

### R19 — Create a human-approved response adapter gateway

- **Why necessary:** Hospital containment can interrupt diagnosis or treatment. The review explicitly prohibits autonomous isolation of MRI, CT, PACS, LIS, medication, or other clinical systems.
- **Before → after:** Recommendation text with ambiguous future action path → isolated response gateway with no model credentials; allowlisted adapter/action/target combinations; dry run; ticket linkage; separation of duties; two-person approval for clinical targets; timeout, rollback, and full audit.
- **Technologies/frameworks:** State machine/saga, policy-as-code, signed approvals, short-lived scoped credentials, vendor API adapters, ITSM integration, safety classifications.
- **Open-source accelerators:** Temporal or Camunda Community where licensing/operations fit, OPA, StackStorm for non-clinical lab automation, WireMock for adapter tests.
- **Effort:** 10–16 weeks for gateway plus 3–6 weeks per adapter; 120–190 person-days.
- **Roles:** Workflow/backend engineers, security architect, SOC/IR lead, biomed and clinical system owner, ITSM engineer, QA.
- **Risks and mitigation:** Wrong target, stale approval, rollback failure, vendor API drift. Resolve asset identity at execution time, expire approvals, simulate first, test adapters against contract sandboxes, and disable clinical actions by deployment policy.
- **Deliverables and acceptance:** approval state machine, policy matrix, adapter SDK, dry-run/rollback, ticket integration, immutable execution record. Acceptance: no action executes without current policy and required approvers; clinical actions remain disabled in pilot; failed actions surface and rollback is tested.

### R20 — Use logical microservices with staged physical extraction

- **Why necessary:** One process cannot safely own high-throughput telemetry and all control-plane functions, but premature service sprawl would add operational failure modes the current team cannot yet support.
- **Before → after:** One API plus one generic worker → domain-enforced modular control plane and separate ingestion/normalization/detection/projector workloads; later extraction based on load, data ownership, fault isolation, and team ownership.
- **Technologies/frameworks:** FastAPI for typed control APIs, Go/Rust only where collector throughput or memory safety justifies it, Kafka events, OpenAPI/AsyncAPI contracts, transactional outbox, backward-compatible schema evolution, Kubernetes only for warranted HA.
- **Open-source accelerators:** FastAPI, SQLAlchemy, Alembic, Buf where Protobuf is used, AsyncAPI Generator, Backstage catalog, Pact, Testcontainers.
- **Effort:** 8–12 weeks for modular boundary refactor; service extraction is phased over 6–12 months.
- **Roles:** Principal architect, backend leads, data-platform lead, SRE, QA/contract-test engineer, product/domain owners.
- **Risks and mitigation:** Distributed monolith, chatty calls, duplicated data, unclear ownership. Each service owns its writes, consumes events for projections, exposes bulk APIs, has a named owner/SLO, and must pass an extraction decision record.
- **Deliverables and acceptance:** domain map, dependency rules, service catalog, API/event contracts, extraction scorecard, first data-plane services. Acceptance: architecture tests reject forbidden imports; no request-path dual writes; a service can be deployed/rolled back independently once extracted; control plane operates when optional graph/AI services are unavailable.

---

## 5. Traceability to every formal review weakness

| # | Review weakness | Covered by | Release gate |
|---:|---|---|---|
| 1 | No tenant or organization isolation | R02, R13, R15 | P0 |
| 2 | Hospital/clinical safety is absent | R01, R10, R19 | P0 |
| 3 | Redis list is the durable ingestion queue | R04, R14 | P0 |
| 4 | Evidence immutability is only an application convention | R06, R15 | P0 |
| 5 | No enterprise identity plane | R03 | P0 |
| 6 | Browser tokens in `sessionStorage` | R03, R17 | P0 |
| 7 | Refresh rotation lacks transaction and family-reuse semantics | R03 | P0 |
| 8 | No encryption-at-rest or KMS design | R06, R15 | P0 |
| 9 | No backup/restore or disaster-recovery proof | R14 | P0 |
| 10 | Detection is easy to evade and poison | R05, R07, R08 | P0 |
| 11 | Rate limiting fails open on Redis outage | R15 | P0 |
| 12 | Supply-chain assurance is missing | R16 | P0 |
| 13 | Test depth is far below surface area | R02–R20, testing strategy | P0 |
| 14 | No TLS termination in supplied stack | R15, hospital deployment | P1 before pilot |
| 15 | Audit coverage is incomplete and co-resident | R06, R15 | P0 |
| 16 | No retention, deletion, or legal-hold lifecycle | R06 | P1 before pilot |
| 17 | Derived-store consistency is not governed | R13 | P1 before pilot |
| 18 | No performance or capacity evidence | R14, R18 | P1 before pilot |
| 19 | No content governance | R05, R07, R09, R11 | P1 before pilot |
| 20 | No tested frontend quality program | R17 | P2 during pilot; critical flows before pilot |

### Module-gap traceability

| Reviewed module | Target recommendation(s) |
|---|---|
| Ingestion and agents | R04, R05 |
| Windows logs and Sysmon | R04, R05, R07 |
| Linux logs | R04, R05, R07 |
| Network packets and NDR | R01, R04, R10, R14 |
| Firewall, DNS, switch and router logs | R04, R05, R10 |
| EDR and cloud logs | R04, R05 |
| Parsing and normalization | R05 |
| Detection engine | R07 |
| Correlation | R08 |
| Timeline reconstruction | R08 |
| Threat intelligence | R09 |
| MITRE mapping | R07, R09 |
| Risk scoring and prioritization | R08, R10 |
| Graph and attack path | R13 |
| Evidence and cases | R02, R06, R13 |
| Assistant | R11, R12 |
| LLM layer | R11 |
| Threat attribution | R12 |
| Search | R13, R14 |
| Frontend | R03, R17 |

### Other cross-cutting review gaps

| Review evidence gap | Treatment |
|---|---|
| Zero commits; all reviewed files untracked | R16 initializes source/release provenance before any pilot build |
| 68 routes but only 17 backend test functions | Test pyramid and coverage gates below; R02/R03 authorization tests are mandatory |
| Dependency audit not independently completed | R16 makes SCA/SBOM/signing release gates |
| No healthcare-domain implementation | R01 and R10; no healthcare claim until lab acceptance |
| No EDR/cloud/identity/SaaS connectors | R04 connector roadmap |
| No ML/LLM/embeddings/evaluation | R11; AI stays disabled until prerequisites and eval gates pass |
| Research efficacy claims lack experiments | Detection and research evaluation plan in R07/R08 and testing strategy |
| No customer, pricing, or pilot validation | Phase 0 design-partner gate; technical build does not substitute for demand evidence |
| No scale, pen, chaos, restore, DR, tenant, or safety evidence | R02, R14, R18 and independent launch gate |

---

## 6. Microservices and deployable breakdown

### 6.1 Deployment principle

“Microservice” below means a bounded capability with an owner, contract, data authority, and failure policy. It does not mean every row must become a separate deployment immediately.

**Design-partner MVP deployments**

1. `web-bff`: React static application plus FastAPI BFF/session endpoints.
2. `control-api`: modular FastAPI deployment containing tenant/policy, cases, assets, content management, intelligence workflow, and reporting modules.
3. `ingestion-gateway`: independent stateless data-plane ingress.
4. `normalizer-worker`: parser/normalization consumer group.
5. `detection-worker`: rule/sequence consumer group.
6. `projection-worker`: PostgreSQL/OpenSearch/graph projectors.
7. `audit-forwarder`: independent append-only audit exporter.

**Enterprise extraction order**

Extract services only when one of these is true: independent scaling is needed; the failure domain is unsafe; data ownership requires isolation; a dedicated team owns the lifecycle; or a hospital deployment option must disable the capability.

### 6.2 Logical service catalog

| Service | Responsibility and API/event boundary | Owned state | SLO/failure policy | Initial deployment |
|---|---|---|---|---|
| Edge gateway/BFF | TLS, WAF, browser session, CSRF, request IDs, tenant selection, API routing | Server-side sessions only | 99.9%; fail closed for auth | Separate |
| Tenant and policy | Organizations, sites, memberships, roles, policy decisions, service accounts | PostgreSQL tenant/policy schema | 99.9%; deny on ambiguity | Module in `control-api` |
| Identity integration | OIDC/SAML/SCIM/JIT mapping and session security events | External IdP authoritative; local subject mapping | IdP dependency with tested break-glass | Module/adapters |
| Case and investigation | Cases, hypotheses, observations, assignments, timeline annotations | PostgreSQL case schema | 99.9%; AI/graph optional | Module, later service |
| Evidence custody | Object registration, manifests, holds, retention, exports, verification | WORM objects plus PostgreSQL catalog | No silent verification failure | Separate before pilot |
| Asset and clinical context | Assets, identifiers, zones, criticality, dependencies, owners | PostgreSQL asset schema | 99.5%; manual fallback | Module, later service |
| Connector management | Collector enrollment, signed config, cursor, health, coverage | PostgreSQL config; collector spool | Source-specific coverage SLO | Module + edge agents |
| Ingestion gateway | mTLS intake, quota, hashing, idempotency, stream publication | No durable business state | Backpressure, never silent drop | Separate |
| Parser/normalizer | Raw validation, OCSF mapping, entity extraction, quarantine | Schema registry/checkpoints | At-least-once and idempotent | Separate worker group |
| Detection content | Rule packages, tests, approval, signing, rollout/rollback | Git/OCI plus PostgreSQL metadata | No unsigned content | Module, later service |
| Detection engine | Stateless rules and stateful event-time sequences | Stream state/checkpoints | Replayable; degrade visibly | Separate worker group |
| Correlation/risk | Entities, timelines, hypotheses, explainable prioritization | PostgreSQL findings; rebuildable features | No opaque score | Worker, later service |
| Threat intelligence | Source registry, STIX/TAXII/MISP jobs, markings, decay, sightings | PostgreSQL intel schema/object archive | Feed failure isolated | Module + scheduled workers |
| Search query/projector | OpenSearch indexing, query, lifecycle, rebuild, checkpoint | OpenSearch projection | Staleness displayed | Separate worker; query module |
| Graph projector/query | Typed temporal projection and exploration | Optional graph store | Never blocks cases/detection | Optional deployment |
| Copilot | Retrieval, inference, citations, eval logging, kill switch | AI run/citation metadata | Disabled on policy/eval failure | Optional separate service |
| Response gateway | Allowlist, dry run, approvals, short-lived vendor credentials, rollback | PostgreSQL response schema | Default disabled; fail closed | Separate, post-pilot |
| Report/export | Async signed case packages and regulator/customer templates | Object output plus job metadata | Idempotent async jobs | Worker/module |
| Notification | Email/ITSM/webhooks with signed delivery and retry | Delivery attempts | Non-blocking to core workflow | Worker/module |
| Audit service/forwarder | Canonical audit events, chaining, external append | Ledger/WORM archive | Independent of app DB | Separate |

### 6.3 Service communication rules

- Browser traffic is REST/JSON through the BFF; no browser calls to internal services.
- Control-plane synchronous calls use mTLS and short deadlines. A dependency cannot create an unbounded request chain.
- Data-plane communication uses versioned Kafka events. Event payloads contain object references, not raw PHI-rich blobs where avoidable.
- State changes and emitted events use a transactional outbox. No database update plus Kafka publish dual write in request code.
- Each extracted service owns its write schema. Cross-service analytics use events or read models, not shared-table mutation.
- OpenAPI covers synchronous APIs; AsyncAPI covers topics/events; both are compatibility-tested.

---

## 7. Data architecture and database schemas

The complete reference DDL is in [`reference-schema.sql`](reference-schema.sql). It is a target logical schema, not a drop-in migration. Service extraction turns the logical schemas into separately owned databases without changing the identifiers or event contracts.

### 7.1 Storage portfolio

| Store | Use | Explicit non-use |
|---|---|---|
| PostgreSQL HA | tenants, identity mappings, assets, cases, evidence catalog, detections/findings, policy, approvals, audit metadata, outbox | raw telemetry blobs or large event lake |
| S3-compatible WORM | raw evidence, normalized Parquet archives, manifests, exports, backups | mutable workflow state |
| Kafka-compatible stream | durable hot replay, consumer decoupling, ordered partitions, backpressure | permanent legal archive |
| OpenSearch | hot/warm event search, aggregations, hybrid RAG retrieval | source of legal truth |
| Graph store (optional) | typed temporal investigation projection | sole evidence path or critical dependency |
| Redis | bounded cache, distributed locks, ephemeral rate limits | durable jobs, sessions of record, evidence |
| External audit ledger | independent tamper signal and audit archive | primary analyst query store |

### 7.2 Core relational domains

```mermaid
erDiagram
  ORGANIZATION ||--o{ TENANT : owns
  TENANT ||--o{ SITE : contains
  TENANT ||--o{ SUBJECT : maps
  TENANT ||--o{ MEMBERSHIP : authorizes
  SUBJECT ||--o{ MEMBERSHIP : receives
  TENANT ||--o{ ASSET : inventories
  ASSET ||--o| CLINICAL_PROFILE : classifies
  TENANT ||--o{ DATA_SOURCE : configures
  DATA_SOURCE ||--o{ COLLECTOR : served_by
  DATA_SOURCE ||--o{ INGESTION_BATCH : emits
  TENANT ||--o{ CASE_RECORD : owns
  CASE_RECORD ||--o{ HYPOTHESIS : tests
  CASE_RECORD ||--o{ OBSERVATION : records
  CASE_RECORD ||--o{ EVIDENCE_ITEM : catalogs
  EVIDENCE_ITEM ||--o{ EVIDENCE_VERSION : versions
  EVIDENCE_ITEM ||--o{ EVIDENCE_RELATION : relates
  CASE_RECORD ||--o{ FINDING : triages
  DETECTION_RULE ||--o{ DETECTION_RULE_VERSION : versions
  DETECTION_RULE_VERSION ||--o{ FINDING : produces
  FINDING ||--o{ FINDING_EVIDENCE : supported_by
  EVIDENCE_ITEM ||--o{ FINDING_EVIDENCE : supports
  TENANT ||--o{ INTEL_OBJECT : governs
  INTEL_OBJECT ||--o{ SIGHTING : observed_as
  TENANT ||--o{ RESPONSE_REQUEST : controls
  RESPONSE_REQUEST ||--o{ RESPONSE_APPROVAL : requires
  TENANT ||--o{ AI_RUN : audits
  AI_RUN ||--o{ AI_CITATION : cites
  TENANT ||--o{ OUTBOX_EVENT : publishes
```

### 7.3 Mandatory row and key rules

- Every tenant-owned table has non-null `tenant_id`.
- Primary domain identifiers are UUIDv7/ULID-compatible UUIDs generated by the service.
- Tenant-crossing foreign keys are composite: `(tenant_id, referenced_id)`.
- RLS is enabled and forced. The application role cannot bypass it.
- The transaction sets `app.tenant_id` only after authenticating membership; jobs set it from a signed message and revalidate.
- Case/evidence deletion is a state transition plus retention workflow, never an application `DELETE`.
- `row_version` or `updated_at` supports optimistic concurrency; APIs require `If-Match` for dangerous updates.
- Stable idempotency keys are scoped to `(tenant_id, actor, route, key)`.
- Raw object location, version ID, hash, size, encryption-key reference, manifest ID, parser version, and schema version are immutable.

### 7.4 Stream topic and event schemas

| Topic | Key | Producer → consumers | Retention/notes |
|---|---|---|---|
| `ch.raw.accepted.v1` | `tenant_id:source_id` | ingestion → custody, normalizer | 7–14 days hot replay; raw body by object reference |
| `ch.raw.quarantine.v1` | `tenant_id:batch_id` | ingestion/normalizer → quarantine workflow | Until resolved/expired by policy |
| `ch.ocsf.events.v1` | `tenant_id:entity_partition` | normalizer → detection, search archive, entity projector | 7–30 days hot; archive to object storage |
| `ch.findings.v1` | `tenant_id:case_or_asset` | detection → correlation, case projector, notification | At least investigation retention |
| `ch.entities.v1` | `tenant_id:entity_id` | entity resolver → graph/search/asset reconciliation | Compacted plus audit history |
| `ch.intel.objects.v1` | `tenant_id:intel_id` | intelligence → detection/intel projector | Marking and expiry mandatory |
| `ch.control.outbox.v1` | `tenant_id:aggregate_id` | control services → projectors | Replayable; contract-versioned |
| `ch.audit.v1` | `tenant_id:sequence` | all services → audit ledger/SIEM | Separate ACL; WORM archive |
| `ch.dlq.<source>.v1` | original key | any consumer → operator workflow | Original headers, error class, attempts, code version |

Common event envelope:

```json
{
  "event_id": "0197...uuid",
  "event_type": "telemetry.normalized",
  "event_version": 1,
  "tenant_id": "0197...uuid",
  "site_id": "0197...uuid",
  "source_id": "0197...uuid",
  "occurred_at": "2026-07-30T08:12:31.123Z",
  "ingested_at": "2026-07-30T08:12:33.004Z",
  "trace_id": "hex-without-PHI",
  "schema": {"family": "ocsf", "version": "pinned-release", "class_uid": 4001},
  "integrity": {
    "raw_object_id": "0197...uuid",
    "sha256": "hex",
    "parser_id": "windows.security",
    "parser_version": "2.3.1"
  },
  "classification": {"data_class": "security-metadata", "contains_phi": false},
  "payload": {}
}
```

---

## 8. API design

The target contract skeleton is in [`openapi-v2.yaml`](openapi-v2.yaml). Breaking tenancy/session changes use `/api/v2`; `/api/v1` remains read-only during a defined deprecation window and is not exposed in new hospital deployments.

### 8.1 API standards

- REST/JSON for analyst and administration workflows; async event APIs for telemetry.
- Tenant is explicit in `/api/v2/tenants/{tenant_id}` and revalidated against session membership and RLS. A path/header value is never trusted by itself.
- `Idempotency-Key` is required on create/upload/action requests.
- Cursor pagination uses opaque signed cursors; hard maximum page size.
- `ETag` and `If-Match` protect concurrent policy, case, content, and approval changes.
- Long operations return `202 Accepted`, `Location`, and a job resource.
- Errors use `application/problem+json` with stable codes, request ID, and no sensitive internals.
- Every response carries `X-Request-ID`; mutating responses include the resulting audit event ID.
- File/data ingestion uses pre-authorized upload or streaming intake with checksum, content-length, and media-type validation.
- Webhooks use mTLS or HMAC signatures, replay windows, delivery IDs, retry, and dead-letter inspection.
- OpenAPI and AsyncAPI compatibility checks block breaking changes.

### 8.2 Resource groups

| Resource group | Representative endpoints | Authorization |
|---|---|---|
| Session/identity | `GET /session`, `POST /session/logout`, `GET /memberships` | authenticated subject |
| Tenants/sites | `GET/PATCH /tenants/{tenant}`, `/sites`, `/members` | tenant admin; separation of duties |
| Sources/collectors | `/sources`, `/collectors/enrollments`, `/coverage`, `/replay-jobs` | integration admin/operator |
| Assets/clinical | `/assets`, `/assets/{id}/clinical-profile`, `/relationships`, `/reconcile-jobs` | analyst read; asset steward write |
| Cases | `/cases`, `/cases/{id}`, `/hypotheses`, `/observations`, `/timeline` | case ABAC/membership |
| Evidence | `/evidence`, `/versions`, `/relationships`, `/holds`, `/exports`, `/verify` | least privilege; reads/exports audited |
| Findings/detection | `/findings`, `/rules`, `/rule-versions`, `/simulation-jobs`, `/feedback` | analyst vs content approver |
| Intelligence | `/intel/sources`, `/objects`, `/sightings`, `/feeds/jobs` | markings plus tenant policy |
| Search/graph | `/events/search`, `/graph/query`, `/projections/status` | tenant/case/data-class filters |
| Copilot | `/copilot/runs`, `/copilot/runs/{id}`, `/copilot/evaluations` | case access; capability flag |
| Response | `/response-requests`, `/dry-run`, `/approvals`, `/execute`, `/rollback` | policy plus two-person rules |
| Audit/admin | `/audit-events`, `/retention-policies`, `/keys/status`, `/service-health` | privileged and independently audited |

### 8.3 Example finding response

```json
{
  "id": "0197...uuid",
  "tenant_id": "0197...uuid",
  "status": "open",
  "rule": {"id": "CH-WIN-0042", "version": "3.1.0", "content_sha256": "hex"},
  "title": "Suspicious credential-access sequence",
  "occurred_at": {"earliest": "2026-07-30T08:10:00Z", "latest": "2026-07-30T08:13:00Z"},
  "assessment": {
    "evidence_confidence": 0.86,
    "threat_likelihood": 0.72,
    "business_impact": 0.95,
    "priority": "critical",
    "explanation": [
      {"component": "clinical_criticality", "value": 0.95, "source": "asset:..."},
      {"component": "sequence_match", "value": 0.82, "source": "rule-run:..."}
    ]
  },
  "supporting_evidence": [{"evidence_id": "0197...uuid", "manifest_verified": true}],
  "counter_evidence": [],
  "provenance": {"run_id": "0197...uuid", "input_offsets": {"partition": 12, "from": 991, "to": 1014}}
}
```

---

## 9. Detection pipeline

```mermaid
flowchart LR
    A[Source health and coverage] --> B[Authenticated ingest]
    B --> C[Raw hash + WORM registration]
    C --> D[Parser validation]
    D -->|bad| Q[Quarantine/DLQ + operator reason]
    D --> E[OCSF normalization]
    E --> F[Entity and asset resolution]
    F --> G[Deterministic atomic rules]
    G --> H[Event-time sequence/window rules]
    H --> I[Source trust, suppression, exceptions]
    I --> J[Finding with rule/input provenance]
    J --> K[Correlation and competing hypotheses]
    K --> L[Explainable clinical priority]
    L --> M[Analyst triage and feedback]
    M --> N[Content metrics, tuning, rollback]
```

### 9.1 Detection stages

1. **Coverage gate:** A rule is “not evaluated” when required sources are unhealthy; absence of telemetry is never interpreted as absence of malicious behavior.
2. **Integrity gate:** Raw object hash and manifest registration must succeed before detection output is eligible for response.
3. **Normalization:** Typed OCSF fields, Unicode canonicalization, clock quality, source trust, and entity identifiers are attached.
4. **Atomic detection:** Deterministic field predicates produce transparent matches.
5. **Temporal detection:** Event-time windows and sequence rules use watermarks and late-event policy; replay produces the same result for the same rule/parser versions.
6. **Suppression/exception:** Explicit tenant/site/asset exceptions have owner, reason, scope, expiry, and audit.
7. **Finding creation:** A finding preserves content version, offsets, evidence IDs, source prerequisites, and calculation components.
8. **Correlation:** Typed, time-bounded edges build hypotheses; common infrastructure is prevalence-weighted; counter-evidence and missing data remain visible.
9. **Priority:** Evidence confidence, threat likelihood, exposure, and business/clinical impact remain separate.
10. **Feedback:** Analyst disposition, reason, and time feed content review; they do not silently mutate historical findings.

### 9.2 Content lifecycle

`draft → test → peer review → signed → lab simulation → shadow → limited tenant canary → general → deprecated → retired`

Promotion gates:

- owner and expiry date;
- source prerequisites and expected coverage;
- positive, negative, obfuscated, late-event, and duplicate fixtures;
- performance budget;
- ATT&CK technique and evidence-strength mapping;
- false-positive baseline and suppression guidance;
- rollback package and content signature.

### 9.3 Initial hospital detection packs

- identity compromise: password spray, impossible/atypical access with strong caveats, privileged group change, service-account misuse;
- endpoint behavior from EDR/Sysmon: credential access, encoded execution, suspicious service/task, defense impairment, ransomware precursors;
- network/DNS: new beacon-like periodicity, DNS tunneling indicators, egress to validated high-confidence intel, unusual clinical-zone cross-segment flows;
- clinical workflow: abnormal PACS/LIS/RIS/HIS access metadata, new vendor remote-access path, critical-asset configuration change, loss of audit source;
- resilience: log clearing, collector silence, clock drift, disabled audit policy, sensor packet loss.

No pack is marketed as “coverage” until its required telemetry and replay corpus are validated at the target hospital.

---

## 10. AI pipeline

```mermaid
flowchart LR
    U[Authorized case question] --> P[Policy and case ACL]
    P --> R[Hybrid retrieval<br/>case evidence + approved runbooks]
    R --> X[Untrusted-content isolation<br/>redaction + injection markers]
    X --> RR[Rerank within allowed set]
    RR --> M[Private/approved model inference]
    M --> V[Structured-output validation]
    V --> C[Citation resolver]
    C --> G{All factual claims grounded?}
    G -->|yes| H[Draft response with uncertainty]
    G -->|no| A[Abstain or remove claim]
    H --> L[Immutable AI run log and evaluation sample]
    A --> L
```

### 10.1 Allowed use cases

- summarize a selected case;
- draft a query that an analyst reviews;
- explain why a versioned detection fired;
- draft incident reports from selected evidence;
- retrieve approved runbook sections;
- suggest next investigative questions.

### 10.2 Prohibited by policy

- primary detection, final severity, or clinical safety decision;
- actor attribution presented as fact;
- unrestricted cross-case/tenant semantic search;
- autonomous containment or credential possession;
- training on customer data without explicit contract, isolation, and governance;
- prompt/log retention by an external provider without approved data terms.

### 10.3 AI controls and evaluation

| Control | Required evidence |
|---|---|
| Retrieval authorization | ACL is applied before lexical/vector retrieval and reranking; cross-tenant canary documents never appear |
| Grounding | Claim-to-citation resolver; citation points to immutable evidence version or approved runbook version |
| Injection resistance | Telemetry is delimited as untrusted content; system instructions are separate; tool calls use typed allowlists |
| Privacy | PHI/data-class filter, redaction/tokenization, private inference or approved zero-retention contract, egress deny |
| Abstention | Threshold and explicit “insufficient permitted evidence” response |
| Reproducibility | model, tokenizer, prompt, retrieval config, corpus snapshot, and code versions logged |
| Quality | frozen hospital-specific evaluation set, groundedness, citation precision/recall, harmfulness, leakage, latency, analyst rating |
| Operations | model kill switch, capacity/latency SLO, drift review, incident procedure, cost/GPU budget |

The vector implementation stays inside pgvector or OpenSearch for v1. A separate vector database is not justified until measured scale or retrieval quality requires it.

---

## 11. Threat-intelligence workflow

```mermaid
flowchart TB
    S[Source request] --> D[Due diligence<br/>license, markings, reliability, privacy]
    D --> Q[Quarantine collection]
    Q --> V[Schema/signature validation]
    V --> N[STIX/MISP normalization and dedup]
    N --> W[Warninglists, allowlists, prevalence]
    W --> C[Confidence, reliability, decay, expiry]
    C --> M[Marking and tenant sharing policy]
    M --> H[Historical match/sighting]
    H --> A[Analyst validation]
    A --> P{Promote?}
    P -->|search only| I[Intel object]
    P -->|detection candidate| T[Content PR and replay tests]
    P -->|reject/revoke| R[Revocation and downstream re-evaluation]
```

### Operational rules

- Feed confidence and source reliability are separate.
- Indicator syntax is not maliciousness.
- TLP/licensing/tenant markings are enforced at storage, query, export, and AI retrieval.
- Expiry/decay is type-specific; IP/domain infrastructure generally decays faster than file hashes.
- High-prevalence internal/CDN/resolver values are warninglisted.
- No external feed causes automatic blocking in the pilot.
- A revoked item triggers downstream impact analysis and, where required, recalculation of open findings without rewriting history.

---

## 12. Hospital deployment architecture

### 12.1 Network zoning

```mermaid
flowchart LR
    subgraph Clinical["Clinical and medical-device VLANs"]
      DEV[Clinical devices]
      PACS[PACS/LIS/RIS/HIS]
      TAP[Existing TAP/SPAN]
    end

    subgraph Collection["Passive sensor / collection zone"]
      ZEEK[Zeek/Suricata sensor]
      RELAY[Syslog/WEF/API relay<br/>encrypted bounded spool]
    end

    subgraph SecurityDMZ["Security integration DMZ"]
      GW[Collector gateway<br/>mTLS, allowlisted ingress]
      TI[Threat-intel proxy<br/>controlled egress]
      ITSM[ITSM/SIEM integration]
    end

    subgraph PlatformZone["CyberHunter protected platform zone"]
      LB[HA load balancer/WAF]
      K8S[3-control-plane Kubernetes/OpenShift/RKE2<br/>or hardened HA VM profile]
      DATA[PostgreSQL/Kafka/Object/OpenSearch<br/>separate encrypted data nodes]
      KMS[Hospital KMS/HSM]
      OBS[Operations and audit]
    end

    subgraph Users["SOC/IR/biomed users"]
      B[Managed browser]
      IDP[Hospital IdP/MFA]
    end

    DEV --> TAP --> ZEEK
    PACS -->|audit metadata/read-only API| RELAY
    RELAY --> GW
    ZEEK --> GW
    GW -->|one-way initiated mTLS where possible| K8S
    TI --> K8S
    K8S --> ITSM
    B --> LB --> K8S
    IDP --> LB
    K8S --> DATA
    K8S --> KMS
    K8S --> OBS
```

### 12.2 Deployment profiles

| Profile | Use | Topology |
|---|---|---|
| Lab | Parser, connector, content, clinical simulator testing | Single-node or small cluster; synthetic/redacted data; no production trust |
| Pilot | One hospital/site/zone, read-only | Dedicated tenant; HA control API, replicated critical stores, no response adapters |
| Enterprise on-prem | Production hospital or hospital group | Three failure domains where available, dedicated data plane, external KMS/HSM, hospital IdP/SIEM/backup |
| MSSP/multi-hospital | Only after independent isolation proof | Strong tenant/key/topic/index separation; operator access JIT/PAM; optional dedicated data planes |
| Disconnected/air-gapped | High-sovereignty environment | Offline signed update bundles, local registry, local model optional, controlled intel import/export |

### 12.3 Hospital safeguards

- No agent is installed on a medical device without manufacturer, biomed, clinical safety, and change approval.
- Passive SPAN/TAP collection is capacity-tested; packet loss is measured.
- DICOM pixel data, HL7 clinical payload, and FHIR patient resources are not ingested unless a separately approved use case requires them. Default scope is audit/access/association metadata.
- Collectors initiate outbound mTLS where possible; no inbound management path from the platform into clinical VLANs.
- Network routes, service accounts, firewall rules, and vendor remote-access dependencies are documented per connector.
- NTP status and clock offset are monitored; event-time uncertainty is preserved.
- Response gateway is disabled for clinical targets during pilot.
- Maintenance windows, downtime procedures, and vendor escalation are part of each connector’s runbook.

### 12.4 Baseline production sizing process

Do not publish a universal node count. Size from:

`events/sec × average normalized bytes × retention × replication/index overhead × peak factor`

Required benchmark tiers:

- small: 5k sustained / 15k peak events per second;
- medium: 25k sustained / 75k peak;
- large: 100k sustained / 250k peak.

Each tier must publish tested ingest latency, detection latency, query p95/p99, daily storage, rebuild time, failure behavior, and cost. The initial pilot should run at 2× measured peak for a 24-hour load test and at forecast peak for a 7-day soak.

---

## 13. DevOps and CI/CD

```mermaid
flowchart LR
    PR[Signed pull request] --> Q[Lint, type, unit, architecture tests]
    Q --> S[SAST, SCA, secrets, IaC, license]
    S --> B[Hermetic build]
    B --> T[Integration, contract, parser fuzz, E2E]
    T --> I[Image/SBOM scan]
    I --> P[Provenance + Cosign signature]
    P --> R[(OCI registry by digest)]
    R --> D[Ephemeral deploy + DAST/performance smoke]
    D --> G{Release approval}
    G -->|approved| C[GitOps canary]
    C --> V[SLO and security verification]
    V -->|healthy| E[Promote same digest]
    V -->|failed| X[Automatic rollback]
```

### 13.1 Pipeline gates

1. **Source:** protected branches, required reviews/CODEOWNERS, signed release tags, no direct production changes.
2. **Quality:** Ruff/mypy/pytest retained; frontend lint/type checks plus Vitest/Playwright/axe; architecture dependency tests.
3. **Security:** Semgrep, Gitleaks, SCA, license policy, IaC/container/Kubernetes scan; malicious test corpus.
4. **Contract:** OpenAPI/AsyncAPI compatibility, consumer/provider contract tests, database migration forward/backward checks.
5. **Build:** pinned builder images and dependencies; reproducible OCI images; non-root, read-only root filesystem, minimal capabilities.
6. **Attestation:** CycloneDX/SPDX SBOM, provenance, vulnerability report, tests, migration manifest, and Cosign signature.
7. **Deployment:** Helm/Kustomize rendered and policy-checked; Argo CD/Flux deploys by immutable digest.
8. **Progressive delivery:** shadow/canary by tenant/site, automatic SLO rollback, content separately promoted from code.
9. **Environment:** dev → integration → security → hospital lab → pilot → production; production data never flows backward.
10. **Emergency:** two-person signed break-glass change, bounded validity, full audit, and mandatory retrospective.

### 13.2 Release artifacts

- OCI images and Helm chart by digest;
- OpenAPI, AsyncAPI, OCSF profile, database migration, rule/parser packages;
- SBOM, provenance, signatures, scan results, licenses;
- upgrade/downgrade and data-migration notes;
- compatibility matrix and published limits;
- restore/rollback steps and customer notification assessment;
- offline update bundle and signature-verification instructions where required.

---

## 14. Monitoring and observability stack

| Layer | Signals | Stack |
|---|---|---|
| Collectors | heartbeat, spool utilization, source cursor, dropped/filtered, clock skew, config signature | OpenTelemetry/Prometheus remote write |
| Kafka | produce error/latency, under-replicated partitions, ISR, consumer lag, disk, DLQ rate | JMX exporter, Prometheus, Grafana |
| Normalization | accepted/quarantined by parser/version/reason, latency, schema conformance, duplicates | OTel metrics/traces, Loki |
| Detection | evaluations, not-evaluated due to coverage, matches, suppressions, rule latency, late events | Prometheus/Grafana |
| Evidence | hash/signature failures, object lock, manifest lag, hold/expiry jobs, export verification | Prometheus plus security alert |
| PostgreSQL | availability, replication lag, connections, locks, slow queries, backup age | postgres_exporter, pgBadger |
| OpenSearch/graph | cluster health, indexing lag, query latency, projection completeness, rebuild status | native exporters/APIs |
| APIs/UI | RED metrics, auth failures, policy denies, page errors, web vitals, synthetic critical paths | OTel, Tempo, Loki, Grafana |
| AI | retrieval count, ACL denials, groundedness sample, abstention, latency, tokens/GPU, injection flags | OTel with no prompt/evidence body |
| Security | privileged access, config/key/policy changes, unusual exports, collector enrollment, response actions | external SIEM plus WORM audit |

### Initial SLOs

| SLI | Target |
|---|---|
| Accepted event durability | 99.999% acknowledged records recoverable or explicitly quarantined; zero silent loss |
| Collector freshness | 99% of enabled critical sources within source-specific heartbeat window |
| Normalization latency | p95 <30 seconds from gateway acknowledgement at rated load |
| High-priority deterministic finding latency | p95 <60 seconds for streaming-capable sources |
| Control API | 99.9% monthly availability; p95 read <500 ms excluding exports/async jobs |
| Search freshness | 99% searchable within 60 seconds; explicit stale indicator |
| Audit append | 99.99% in ledger within 60 seconds; local buffering and page on breach |
| Backup | PostgreSQL PITR/archive current within 15 minutes; daily verification |

Use multi-window burn-rate alerts. Avoid alerts on every transient error; page only actionable SLO or security conditions and route non-urgent quality trends to tickets.

---

## 15. Security hardening checklist

### Governance and threat model

- [ ] Intended/prohibited use, trust boundaries, data classification, abuse cases, and clinical hazard register approved.
- [ ] NIST CSF target profile, ASVS L2 baseline, control owners, exceptions, and evidence repository exist.
- [ ] Tenant, support, MSSP, break-glass, AI, connector, and response threat models are reviewed at least annually and after material change.
- [ ] Supplier incident, vulnerability disclosure, patch, and customer-notification SLAs are defined.

### Identity and authorization

- [ ] OIDC/SAML federation and phishing-resistant MFA for privileged roles.
- [ ] SCIM/JIT lifecycle; disabled IdP account removes access within SLA.
- [ ] BFF uses `Secure`, `HttpOnly`, `SameSite` cookies; no tokens in browser-accessible storage.
- [ ] CSRF, fixation, refresh-family reuse, concurrent refresh, logout, password/key rotation tests pass.
- [ ] RLS forced on tenant tables; composite tenant FKs; no owner/superuser application connection.
- [ ] OPA deny-by-default; JIT/PAM for support and production access; quarterly access review.

### Data protection and evidence

- [ ] TLS at edge and mTLS internally; approved cipher/protocol policy and automated expiry monitoring.
- [ ] Envelope encryption; per-tenant encryption context/keys as required; HSM/KMS rotation and break-glass.
- [ ] Backups encrypted with separately controlled keys and tested restore.
- [ ] Raw evidence uses Object Lock/WORM, signed manifests, immutable versions, legal hold, and offline verifier.
- [ ] Retention/deletion is data-class, jurisdiction, tenant, and hold aware.
- [ ] Secrets are never in code, images, logs, traces, reports, or GitOps plaintext.

### Network and workloads

- [ ] Default-deny Kubernetes/host firewall rules; explicit source/destination/port/data-flow inventory.
- [ ] Containers run non-root, read-only filesystem, dropped capabilities, seccomp/AppArmor/SELinux, resource limits.
- [ ] Images allowed only by registry/digest/signature and admission policy.
- [ ] Separate namespaces/accounts/networks for control, data, observability, and security administration.
- [ ] No platform-initiated clinical VLAN connection by default; collector outbound mTLS only.
- [ ] Egress allowlist for intel, updates, and approved inference; DNS/proxy logs monitored.

### Application and API

- [ ] Input size/type/schema limits, archive-bomb protection, path/file-name canonicalization, malware-safe processing.
- [ ] Idempotency, optimistic concurrency, cursor signing, mass-assignment protection, and object-level authorization tests.
- [ ] Rate limits have local bounded fallback; auth/reset/export fail closed under dependency failure.
- [ ] CSP without unsafe script, Trusted Types where feasible, output encoding, dependency integrity, clickjacking and MIME controls.
- [ ] Errors never leak stack, query, secret, object location, cross-tenant existence, or sensitive policy detail.
- [ ] All reads of sensitive evidence plus exports/admin/policy/key/response actions are independently audited.

### Pipeline and content

- [ ] Raw input preserved before parsing; canonical IDs; parser/rule/schema/source-trust version included.
- [ ] Schema compatibility, fuzz/property tests, DLQ/quarantine, backpressure, and replay exercised.
- [ ] Detection/intel/parser/prompt/runbook packages are reviewed, signed, staged, measured, and reversible.
- [ ] Projection lag and completeness visible; rebuild and reconciliation tested.
- [ ] AI retrieval ACL precedes search; prompt injection, poisoning, leakage, unsafe output, and denial-of-wallet tests pass.
- [ ] AI and graph can be disabled without degrading core case/evidence operation.

### Operations and recovery

- [ ] Immutable backups, PITR, restore order, dependency inventory, clean-room and ransomware recovery procedures.
- [ ] Quarterly restore and annual/major-change DR/clinical tabletop.
- [ ] RPO/RTO and capacity/soak results meet published limits.
- [ ] Key/certificate expiry, audit gaps, collector silence, stream lag, projection staleness, and object-integrity failures page owners.
- [ ] Independent penetration test/red team has no unresolved critical/high findings before enterprise launch.

---

## 16. Testing and assurance strategy

### 16.1 Test pyramid and ownership

| Layer | Scope | Tools/examples | Gate |
|---|---|---|---|
| Unit | domain rules, policy helpers, score components, parsers, manifest verification | pytest, Vitest, Hypothesis | every PR; fast |
| Architecture | module dependency boundaries, forbidden direct store access, tenant repository contract | import-linter/custom checks | every PR |
| Schema/contract | OpenAPI/AsyncAPI/OCSF compatibility, producer/consumer contracts, adapter mocks | Schemathesis, Pact, Apicurio, WireMock | every PR/release |
| Component | PostgreSQL RLS, Kafka redelivery, object lock client, OpenSearch projector, IdP mapping | Testcontainers, LocalStack only where behavior is adequate, real service CI | every PR/nightly |
| Integration | ingest → WORM → normalize → detect → finding → case → audit | isolated stack with deterministic corpus | merge/release |
| UI/E2E | login, tenant switch, triage, evidence verify/export, hold, rule promotion, approval denial | Playwright, MSW, axe-core | merge/release |
| Security | SAST/SCA/secrets/IaC/container, authorization abuse, XSS/CSRF/SSRF, parser fuzz, tenant isolation | Semgrep, Trivy, ZAP, Atheris, Schemathesis | merge/release |
| Detection | positive/negative/obfuscated/late/duplicate/missing-source corpus, adversary emulation | Sigma tests, Atomic Red Team, Caldera lab | content promotion |
| AI | injection, poisoning, cross-tenant canary, PHI leakage, grounding, citation, abstention, unsafe tool | promptfoo, garak, Giskard, curated eval | model/prompt/corpus promotion |
| Performance | rated EPS, search/API concurrency, report/export, tenant noisy neighbor, 7-day soak | k6, Locust, Kafka perf tools | release/capacity change |
| Resilience | kill workers/nodes, Redis loss, Kafka broker loss, DB failover, object latency, index corruption | Toxiproxy, Chaos Mesh/Litmus | release/quarterly |
| Recovery | PITR, object/manifest restore, projection rebuild, clean-room black start | scripted exercise | quarterly and launch |
| Independent | penetration, architecture, clinical safety, privacy/control assessment | external assessors | pilot/enterprise gates |

### 16.2 Mandatory high-risk scenarios

- same UUID guessed across tenants in every API, export, job, cache, index, graph, webhook, AI retrieval, and support tool;
- consumer crash after side effect but before offset commit; duplicate and out-of-order delivery;
- raw-object hash mismatch, missing object version, broken manifest chain, expired signing certificate;
- malicious CSV/JSON, Unicode confusables, huge fields, decompression bomb, parser timeout, schema drift;
- clock skew, delayed event, source silence, cleared Windows log, disabled collector, partial network visibility;
- Redis unavailable during login/password reset/API flood;
- stolen refresh token replayed concurrently;
- object-store/index/graph unavailable while case/evidence workflows continue or degrade explicitly;
- feed revocation and TLP restriction after an IOC contributed to an open finding;
- prompt injection inside evidence/runbook, cross-tenant vector canary, citation to superseded or held evidence;
- wrong clinical asset identity, stale approval, response adapter timeout, and failed rollback in lab;
- full-region/rack dependency loss and clean restoration from immutable backup.

### 16.3 Quality thresholds

- 100% branch coverage is not the objective; 100% of critical authorization, custody, key, retention, response, and tenant boundary cases is.
- New/changed domain code target ≥80% meaningful line/branch coverage, with mutation testing on policy/custody rules.
- No known critical/high exploitable vulnerability at release; exceptions require compensating controls, owner, expiry, and executive acceptance.
- Fuzz tests run continuously for parsers; no crash, unbounded memory, path escape, or secret leakage.
- Performance results use production-like schemas, shard counts, TLS, auth, and replication—not single-node shortcuts.

---

## Limitations, uncertainty, and validation obligations

This blueprint is a target design, not evidence that the target has been implemented or that CyberHunter will be effective in a hospital. The architecture is robust to known review findings by design, but its most important claims remain conditional:

- **Effort and staffing are planning ranges.** Connector complexity, hospital change windows, vendor access, procurement, and clinical-safety review can extend them materially.
- **SLOs are design targets.** They become commitments only after representative load, soak, failure, restore, and black-start results exist for a named deployment profile.
- **Detection quality is unknown.** Synthetic adversary emulation establishes repeatability, not field precision, recall, or analyst value. A hospital-specific corpus and labeled exercises are required.
- **Clinical integration feasibility is unknown.** Vendor capabilities, PHI exposure, network topology, and biomedical approval must be validated per hospital and per connector.
- **AI model choice remains open.** Model, embedding, reranker, hosting, licensing, and evaluation decisions must be made against a frozen approved corpus; no vendor/model is pre-approved by this blueprint.
- **Compliance is not conferred by architecture.** Legal counsel, privacy, clinical-safety leadership, customer assessors, and certification bodies determine applicability and sufficiency.
- **Market proof is absent.** The redesign can make the product safer and more operable, but it cannot substitute for paid design partners, renewal evidence, willingness to pay, or a repeatable deployment motion.

Robustness comes from explicit stage gates: every assumption above has a test, owner, evidence artifact, and stop condition in the phased plan. A failed gate pauses expansion; it does not authorize weakening the requirement or changing the product claim.

---

## 17. Phased implementation plan: MVP to enterprise

### Phase 0 — Reset, discovery, and safety contract (weeks 1–4)

**Objectives:** stop unsupported positioning; initialize release provenance; secure design partners; define safety/data boundaries.

**Deliverables**

- protected Git history, CODEOWNERS, issue/risk registers;
- intended/prohibited use and clinical hazard log;
- 10 structured hospital interviews; at least three qualified design-partner candidates;
- tenant/data-flow/threat models; target SLOs; success metrics and RACI;
- current-to-target backlog mapped to R01–R20.

**Exit gate**

- written problem statements and pilot boundary;
- CISO/privacy/biomed/clinical-safety approval;
- no production deployment and no autonomous response claim.

### Phase 1 — Secure platform foundation (weeks 5–12)

**Objectives:** make tenant, identity, build, and service boundaries trustworthy.

**Deliverables**

- PostgreSQL tenant schemas/RLS and isolation tests;
- OIDC/SAML BFF, secure cookies, session-family reuse controls;
- modular control-plane boundaries and `/api/v2`;
- CI security gates, SBOM, provenance, signing, GitOps lab;
- TLS/mTLS and KMS design; comprehensive audit taxonomy.

**Exit gate**

- zero cross-tenant results in automated negative suite;
- no browser-readable token;
- unsigned builds cannot deploy;
- threat model approved.

### Phase 2 — Design-partner MVP data plane (weeks 13–22)

**Objectives:** continuous collection, durable replay, canonical schema, and real evidence custody.

**Deliverables**

- ingestion gateway, Kafka, schema registry, local spool, DLQ/replay;
- WEF/Sysmon, Linux, syslog/DNS/firewall connectors;
- OCSF profile and versioned parser SDK;
- WORM evidence objects, signed manifests, export verifier;
- source coverage and pipeline observability.

**Exit gate**

- crash/replay test shows no silent loss;
- every normalized event resolves to raw evidence/parser version;
- critical source gaps page operators;
- offline evidence export verifies.

### Phase 3 — Detection, workflow, and hospital context (weeks 23–34)

**Objectives:** replace heuristic detections and integrate clinical importance safely.

**Deliverables**

- detection-as-code engine, temporal rules, content CI, suppressions, rollback;
- entity resolution, timeline uncertainty, explainable priority;
- asset/biomed/CMDB reconciliation and clinical criticality;
- read-only DICOM association/IHE ATNA/FHIR AuditEvent lab connectors;
- refactored analyst triage, saved views, case evidence lineage.

**Exit gate**

- representative corpus has deterministic expected results;
- ≥95% of pilot critical assets mapped to owner/zone;
- no pixels/clinical payload captured;
- tabletop completes without autonomous clinical action.

### Phase 4 — Controlled read-only hospital pilot (weeks 35–46)

**Objectives:** establish real operating and commercial evidence.

**Scope:** one hospital, one agreed zone/use case, dedicated deployment, weekly review, no containment.

**Measured outcomes**

- telemetry coverage/loss/latency and false positives per asset-day;
- detection precision/recall on validated exercises where feasible;
- analyst task time, MTTD/MTTR contribution, case completeness, usability;
- source and projection availability, storage/cost, safety/privacy events;
- support load and deployment effort.

**Exit gate**

- no safety/privacy incident;
- agreed source coverage and stable pipeline SLOs;
- design-partner acceptance and paid continuation decision;
- unresolved limitations documented, not marketed away.

### Phase 5 — Enterprise reliability, AI, and response governance (weeks 47–60)

**Objectives:** pass enterprise operational gates and add optional intelligence safely.

**Deliverables**

- HA/DR profiles, backup/PITR, black-start restore, 2× peak load and 7-day soak;
- projection reconciliation/rebuild, retention/legal hold, independent audit ledger;
- governed STIX/TAXII/MISP workflow;
- constrained case copilot with frozen evaluation;
- response approval gateway in lab; clinical adapters remain disabled.

**Exit gate**

- tested RPO ≤15 minutes and RTO ≤4 hours;
- AI factual samples cite permitted evidence or abstain;
- no critical/high findings in internal red-team readiness;
- capacity envelope published.

### Phase 6 — Independent enterprise launch gate (weeks 61–72)

**Objectives:** convert a successful pilot platform into a contractable release.

**Deliverables**

- independent penetration and tenant-isolation assessment;
- clinical safety/privacy/control assessment and remediation;
- CERT-In/HIPAA-ready incident and evidence packages as applicable;
- upgrade/rollback/offline update tests;
- 24×7 ownership, support, vulnerability, notification, and customer success processes.

**Exit gate**

- no unresolved critical/high security finding;
- required legal/privacy/clinical approvals;
- restore, failover, incident, and support exercises pass;
- two or more referenceable paid deployments or an explicit board decision accepting concentration risk.

### Phase 7 — Repeatable multi-hospital scale (months 18–24)

**Objectives:** scale without weakening isolation or creating country/product forks.

**Deliverables**

- connector/content SDK and signed marketplace;
- MSSP operator plane with JIT/PAM and audited delegated administration;
- data-residency/deployment profiles, localization, policy packs;
- service extraction based on measured hotspots;
- cost-to-serve, SRE automation, compatibility certification.

**Exit gate**

- noisy-neighbor and tenant/key separation tests at target scale;
- repeatable deployment and upgrade within published effort;
- support and unit economics meet board-approved targets.

---

## 18. Team and operating model

### Core product team at peak

| Role | FTE | Primary accountability |
|---|---:|---|
| CTO/principal architect | 1 | architecture decisions, risk acceptance, service boundaries |
| Product manager/healthcare workflow lead | 1 | intended use, design partners, outcome metrics |
| Backend/control-plane engineers | 2–3 | tenancy, cases, policy, APIs, evidence catalog |
| Data/stream/integration engineers | 3 | collectors, Kafka, normalization, connectors |
| Detection/intelligence engineers | 2 | content, correlation, ATT&CK, TI |
| Frontend/product designer | 2–3 | analyst workflows, accessibility, UI quality |
| SRE/DevSecOps engineers | 2 | platform, CI/CD, observability, HA/DR |
| Product security/QA engineers | 2 | threat model, security automation, fuzz/e2e/resilience |
| ML engineer/evaluation lead | 1 from Phase 5 | constrained copilot and model governance |
| Privacy/clinical safety/biomed advisors | 0.5–1 combined | PHI, safety, vendor and clinical approval |

Hospital participation is not optional: CISO/SOC, infrastructure/network, IAM, privacy/legal, biomed, PACS/LIS/RIS/HIS owners, service desk, BCP/DR, and procurement must have named accountable owners.

### Architecture governance

- Weekly architecture/risk review with written ADRs.
- Content review board for parsers, detections, intel, prompts, runbooks, and response adapters.
- Clinical safety board for source/action changes affecting clinical zones.
- Monthly SLO/capacity/security review; quarterly access, restore, and risk review.
- Blameless incident review with tracked corrective actions and customer impact assessment.

---

## 19. Technology decisions and open-source portfolio

| Capability | Primary choice | Why | Alternative/constraint |
|---|---|---|---|
| Control API | FastAPI/Python retained | typed API and current code leverage | keep heavy telemetry out of request handlers |
| Web | React/TypeScript retained | current viable stack; refactor by domain | no rewrite without workflow evidence |
| System of record | PostgreSQL + RLS + Patroni | transactions, policy, outbox, mature recovery | tenant RLS must be forced and tested |
| Event stream | Apache Kafka via Strimzi | durable replay, consumer isolation, partitions | operational maturity required |
| Schema registry | Apicurio Registry | open contracts for JSON Schema/Avro/Protobuf | pin compatibility policy |
| Event schema | OCSF profile | vendor-neutral security normalization | preserve raw and govern extensions |
| Raw evidence | approved S3-compatible Object Lock | WORM, versions, retention, tiering | validate exact compliance-mode semantics |
| Search | OpenSearch | open ecosystem, lifecycle, security-event search | do not operate a duplicate ClickHouse lake initially |
| Graph | optional rebuildable projection | useful exploration if analyst value is measured | not critical path; license/HA reviewed |
| Cache/rate helper | Redis | low-latency ephemeral state | never durable jobs/evidence |
| Identity | hospital IdP; Keycloak for lab/broker | enterprise OIDC/SAML path | IdP stays authoritative |
| Policy | OPA | centralized testable policy-as-code | database RLS remains last line |
| Secrets/workload identity | hospital KMS/HSM + SPIRE/cert-manager | key custody and mTLS automation | OpenBao/SoftHSM only in approved non-prod use |
| Observability | OpenTelemetry + Prometheus/Grafana/Loki/Tempo | vendor-neutral full-stack signals | security audit goes to independent SIEM/ledger |
| GitOps | Argo CD or Flux + Helm/Kustomize | declared, auditable, reversible deployment | same signed digest promoted |
| AI serving | private vLLM/approved provider | isolation and model choice | optional and kill-switchable |
| Vectors | pgvector or OpenSearch | avoids premature vector store | separate store only after measurement |
| TI | MISP/OpenCTI integration; STIX/TAXII | governed sharing and lifecycle | no feed-to-blocking shortcut |

Authoritative technology references checked for this blueprint include the [OCSF schema project](https://github.com/ocsf/ocsf-schema), [Apache Kafka documentation](https://kafka.apache.org/documentation/), [OpenTelemetry Collector and semantic conventions](https://opentelemetry.io/docs/collector/), [Keycloak identity brokering documentation](https://www.keycloak.org/docs/latest/server_admin/), and [OASIS STIX/TAXII documentation](https://oasis-open.github.io/cti-documentation/). Version numbers must be pinned by the release process, not copied indefinitely from this document.

---

## Further decisions required before implementation starts

1. Which country/jurisdiction and hospital type is the first paid design partner?
2. What sustained/peak EPS, daily ingest, hot-search retention, archive retention, concurrent analysts, and evidence-export volume must the pilot support?
3. Which three source families create the most decision value for the first use case, and which are explicitly out of scope?
4. Does the hospital operate Kubernetes/OpenShift/RKE2 reliably, or should the first HA profile use hardened VMs?
5. Which hospital IdP, KMS/HSM, SIEM, ITSM, CMDB/biomed inventory, backup, and monitoring platforms are mandatory integration points?
6. What data is classified as PHI or sensitive personal data, and can the pilot meet its objective with audit metadata only?
7. Who has 24×7 authority to stop ingestion, revoke a collector, disable AI, declare an evidence-integrity incident, and trigger clinical downtime procedures?
8. What measured analyst-time, coverage, false-positive, evidence-quality, and deployment-effort thresholds trigger pilot renewal?

Until these are answered, the architecture remains intentionally vendor-neutral and the estimates remain ranges.

---

## 20. Final launch criteria

CyberHunter is eligible for a hospital **read-only pilot** only when:

- R01–R07, R13–R18, and the pilot portions of R10 are implemented and verified;
- tenant isolation, secure sessions, WORM custody, durable ingestion, audit, and restore tests pass;
- representative source coverage and capacity are measured;
- privacy, biomed, clinical safety, CISO, and infrastructure owners approve the deployment;
- no autonomous or active clinical action exists.

CyberHunter is eligible for **enterprise production** only when:

- all R01–R20 controls applicable to the purchased capabilities pass;
- the independent pen/tenant assessment has no unresolved critical/high findings;
- RPO/RTO, failover, black-start restore, evidence verification, retention/hold, and key rotation are demonstrated;
- detection, analyst, safety, and operational outcomes are measured in a real pilot;
- AI and response remain optional, separately gated capabilities;
- support, vulnerability response, incident notification, and upgrade/rollback operations are staffed and rehearsed.

Until those gates pass, the correct product label is **design-partner clinical incident workbench**, not production XDR, autonomous SOC, or hospital-safe enterprise platform.
