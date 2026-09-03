# CyberHunter launch-review evidence notes

Snapshot date: 2026-07-30 (Asia/Calcutta)

## Decision

Question: should the repository in this workspace be launched commercially into
hospital production, funded as an enterprise security product, or deployed by a
hospital now?

Decision population: the current uncommitted repository state, not a future
roadmap implementation and not the research concept alone.

## Repository verification

- Git branch: `main`; zero commits; the reviewed product files are untracked.
- Backend API inventory: 68 route decorators across the FastAPI route modules.
- Automated backend test inventory: 17 `test_` functions.
- Backend verification: `python -m pytest -q` passed 17 tests in 12.61 seconds,
  with one Starlette/httpx deprecation warning.
- Backend static checks: Ruff passed; mypy passed across 72 source files.
- Frontend static checks: TypeScript passed; ESLint passed.
- Frontend production build: Vite passed after the sandboxed child-process
  restriction was lifted; 1,701 modules transformed, with a 306.23 kB
  JavaScript bundle (92.06 kB gzip) and a 24.71 kB CSS bundle (5.95 kB gzip).
- Dependency audit: not independently completed. The first attempt could not
  use the normal cache in the sandbox. The isolated-cache retry required access
  to the public package index, and that external inventory transmission was not
  approved. The repository CI configuration includes `pip-audit`, but this
  review does not treat configuration as execution evidence.
- Healthcare-domain repository search: no matches for healthcare, hospital,
  HIPAA, HL7, FHIR, DICOM, PACS, LIS, RIS, patient, PHI, or medical device in
  the product README, docs, backend, or frontend.

## Capability boundary

Observed product scope:

- manual file upload for Sysmon, Zeek, Suricata, Windows event logs, generic
  JSON, and CSV;
- deterministic keyword/sub-string detections and a small seeded MITRE mapping;
- PostgreSQL-backed cases, evidence, observations, investigations, and audit
  metadata;
- Redis list-based asynchronous ingestion;
- optional Elasticsearch search and Neo4j investigation projection;
- deterministic template/heuristic assistant output;
- React analyst console.

Not observed:

- continuous production collectors, agents, syslog/WEF, hospital application or
  medical-device integrations;
- tenant or organization isolation;
- OIDC/SAML SSO or MFA;
- durable acknowledged stream, retry, dead-letter, replay, or backpressure;
- immutable/WORM raw evidence, signed hash chains, KMS-backed encryption, or
  external audit ledger;
- production detection content lifecycle, Sigma/YARA execution, temporal
  correlation engine, causal reconstruction, attribution, ML models, LLM calls,
  embeddings, RAG, GraphRAG, GNNs, or autonomous agents;
- performance, scale, restore, disaster-recovery, chaos, penetration, tenant
  isolation, or hospital-safety evidence.

The research package itself states that detection, fusion, reconstruction,
attribution, workload, and analyst-efficacy claims are not yet supported by
experiments. The strict IEEE review in the repository gives the paper an
overall 5.8/10 and a reject verdict, chiefly for missing experiments.

## Score rubric

Scores are expert judgment on a 0-10 launch-gate scale:

- 0-2: absent or concept-only;
- 3-4: prototype evidence with material production gaps;
- 5-6: credible pilot capability with incomplete enterprise proof;
- 7-8: production-capable with bounded gaps;
- 9-10: independently validated, scaled, and commercially repeatable.

Dimension scores:

| Dimension | Score |
|---|---:|
| Innovation | 5.0 |
| Technical depth | 4.0 |
| Commercial value | 3.0 |
| Scalability | 2.5 |
| Security | 4.0 |
| Healthcare readiness | 0.5 |
| Market readiness | 1.5 |
| Research value | 6.5 |
| Implementation feasibility | 4.0 |
| Overall readiness | 3.1 |

These scores are assessments, not measured KPIs. The overall is a panel
judgment rather than a mechanical average; healthcare, security, and market
readiness are launch-gate constraints.

## Market-sizing calculation

Initial geography was not provided. India is used as a transparent working
assumption because of the project context.

- Official planning estimate: approximately 43,000 private hospitals in 2019.
- Assumed beachhead: 1%-3% of those hospitals, rounded to 500-1,500 accounts.
- Assumed post-readiness annual contract value: INR 36-90 lakh.
- Beachhead serviceable annual market:
  - low: 500 x INR 36 lakh = INR 180 crore;
  - high: 1,500 x INR 90 lakh = INR 1,350 crore.
- Capacity-based three-year obtainable range:
  - low: 10 customers x INR 36 lakh = INR 3.6 crore ARR;
  - base: 15 customers x INR 54 lakh = INR 8.1 crore ARR;
  - high: 25 customers x INR 90 lakh = INR 22.5 crore ARR.

All account filters, prices, win rates, and implementation capacity values are
planning assumptions. There are no customer interviews, letters of intent, paid
pilots, win/loss data, or validated willingness-to-pay artifacts in the
workspace. The market estimate is therefore low confidence and must not be
presented as validation.

## Validation assessment

Overall analytical status: share with caveats.

Verified:

- repository capabilities and important absences;
- automated test and static-check outcomes;
- the arithmetic of the market and labor-savings examples;
- current primary-source framework/version claims cited in the report;
- competitor capability summaries from official vendor documentation.

Not verified:

- customer demand, pricing, sales cycle, procurement feasibility, retention, or
  willingness to pay;
- production telemetry throughput, detection efficacy, false-positive rate,
  attack coverage, analyst-time reduction, MTTR improvement, RTO/RPO, or total
  cost in a real hospital;
- completeness of dependency vulnerabilities;
- legal compliance or certification.

The recommendation deliberately blocks commercial hospital production launch
despite successful unit/interface checks because those checks do not address
the safety, isolation, resilience, integration, detection, and compliance
properties required by the decision.
