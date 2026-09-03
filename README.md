# CYBERHUNTER

CYBERHUNTER 1.0 is an evidence-centric cybersecurity investigation platform built with FastAPI and React. The implementation includes authentication, revocable refresh-token sessions, RBAC, account lockout, password reset token architecture, health checks, case management, immutable evidence, observations, investigations, evidence relationships, audit logging, database migrations, enterprise search, graph hunting, intelligence, reporting, and an analyst console.

The platform is designed for defensive investigation support. It is not a substitute for validated sensor coverage, external threat-intelligence feeds, analyst review, penetration testing, or a deployment-specific security assessment. See [Security and Trust Model](docs/SECURITY.md).

## Stack

- Backend: Python, FastAPI, SQLAlchemy, Alembic, PostgreSQL, Redis, Elasticsearch
- Frontend: React, TypeScript, Vite, TailwindCSS, React Query, Zustand
- Runtime: Docker Compose with API, worker, web, PostgreSQL, Redis, Neo4j, and Elasticsearch

## Quick Start

```bash
cp .env.example .env
docker compose up --build
```

Open the application at `http://localhost:8080`.

Default development admin:

- Email: `admin@cyberhunter.dev`
- Password: `Cyberhunter!ChangeMe123`

Change these values before using any shared or production environment.

Optional development seed:

```bash
docker compose --profile seed run --rm seed
```

Sample telemetry for upload testing is available under `samples/telemetry/`.

### Standalone development mode

When Docker is unavailable, the API can run with `CH_EMBEDDED_MODE=true`, a SQLite
database URL, and `CH_REDIS_URL=memory://`. This mode retains cases, evidence, audit
events, and queued uploads in SQLite; queued ingestion runs as an API background task;
and graph/search requests use database-backed fallbacks. It is deliberately rejected
when `CH_ENVIRONMENT=production` and is not a production topology.

Windows PowerShell, terminal 1 (API):

```powershell
cd backend
New-Item -ItemType Directory -Force ..\.run | Out-Null
$env:CH_EMBEDDED_MODE="true"
$env:CH_DATABASE_URL="sqlite+pysqlite:///../.run/cyberhunter-dev.db"
$env:CH_REDIS_URL="memory://"
$env:CH_ELASTICSEARCH_URL="memory://"
$env:CH_NEO4J_URI="memory://"
$env:CH_FIRST_SUPERUSER_EMAIL="admin@cyberhunter.dev"
$env:CH_FIRST_SUPERUSER_PASSWORD="Cyberhunter!ChangeMe123"
.\.venv\Scripts\python.exe -m cyberhunter.seed
.\.venv\Scripts\python.exe -m uvicorn cyberhunter.main:app --host 127.0.0.1 --port 8000
```

Windows PowerShell, terminal 2 (web console):

```powershell
cd frontend
corepack pnpm install
corepack pnpm dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173`, sign in with the development admin above, select a
case, and open **Workspace**. The evidence-backed readout includes confidence and
threat gauges, deterministic module consensus, named MITRE ATT&CK mappings, a case
and attack timeline, producer attribution, a high-level evidence chain, and an
interactive indicator-to-alert knowledge graph.

## VS Code

The repository includes VS Code tasks for the Docker-first developer workflow:

- `CYBERHUNTER: Run Platform` starts the full stack with `docker compose up --build -d`.
- `CYBERHUNTER: Stop Platform` stops the stack.
- `CYBERHUNTER: Seed Development Data` loads the development seed profile.
- `CYBERHUNTER: Backend Tests` runs the backend test suite inside the API container.
- `CYBERHUNTER: Launch Web Console` starts the platform and opens `http://localhost:8080`.

Install Docker Desktop, Node.js LTS, Python 3.12, and VS Code locally before using the editor tasks.

## Services

- API: `http://localhost:8000`
- API docs: `http://localhost:8000/docs`
- Web: `http://localhost:8080`
- PostgreSQL: `localhost:5432`
- Redis: `localhost:6379`
- Neo4j Browser: `http://localhost:7474`
- Neo4j Bolt: `bolt://localhost:7687`
- Elasticsearch: `http://localhost:9200`
- Metrics: `http://localhost:8000/metrics`

## Repository Layout

```text
backend/
  alembic/                 Database migrations
  src/cyberhunter/
    api/                   Versioned HTTP API
    core/                  Settings, security, logging, error handling
    domain/                Domain enums and durable concepts
    infrastructure/        Database, Redis, Elasticsearch, ORM models
    schemas/               API contracts
    services/              Business services
docs/                      Installation, admin, API, plugin, and release docs
samples/telemetry/         Representative upload files for development
frontend/
  src/
    api/                   HTTP client and query functions
    components/            Reusable UI components
    pages/                 Console screens
    store/                 Zustand state
    types/                 Shared TypeScript types
```

## Security Notes

- JWT signing keys are configured through environment variables.
- Passwords are hashed with bcrypt via Passlib.
- Refresh tokens are opaque, stored only as hashes, and rotated on refresh.
- Account lockout limits repeated failed authentication attempts.
- RBAC roles are `admin`, `analyst`, `threat_hunter`, and `viewer`.
- Password reset tokens are stored as hashes; development responses expose the token for local testing only.
- Sensitive auth endpoints are protected by Redis-backed rate limiting.
- API traffic is protected by global Redis-backed rate limiting.
- Security headers are applied to every response.
- API errors use a stable problem-details shape and avoid leaking internals.
- Authentication state is scoped to browser session storage, access tokens are bound to revocable server sessions, and expired access tokens are rotated once through the refresh flow.
- Mutating business actions write durable audit events.
- CORS is explicit and environment-driven.
- Containers run as non-root users where practical.

## Evidence Engine

Evidence is immutable. Any correction or enrichment creates a new evidence version linked to the previous record. Cases can be assigned and closed, evidence can be searched and filtered, relationships explain how evidence objects support or contradict each other, observations capture analyst findings, and investigations track hypotheses and findings inside a case.

Core API groups:

- `/api/v1/auth`: registration, login, refresh, logout, profile, sessions, password reset
- `/api/v1/users`: admin user management and RBAC
- `/api/v1/cases`: case lifecycle, assignment, closure, observations, investigations, timeline
- `/api/v1/evidence`: evidence search, detail, versioning, relationships
- `/api/v1/ingestion`: telemetry plugin discovery, upload, validation, parsing, normalization
- `/api/v1/detection`: behavior/rule/correlation detection, observations, risk, timeline, case links
- `/api/v1/graph`: Neo4j-backed knowledge graph sync, search, exploration, campaigns
- `/api/v1/intelligence`: IOC extraction, IOC database, MITRE mapping, threat-intel plugins
- `/api/v1/assistant`: summaries, explanations, reports, recommendations, Attack DNA
- `/api/v1/search`: Elasticsearch-backed advanced search and async indexing
- `/api/v1/enterprise`: plugins, safe configuration, dashboards, audit trail

## AI Investigation Assistant

The assistant never attacks systems, executes containment, or performs hack-back. It assists analysts by
summarizing investigations, explaining suspicious activity, suggesting investigation paths, predicting likely
next attacker behavior, and recommending approved defensive actions. Every recommendation is approval-required
and cites supporting evidence.

Approved defensive recommendations include:

- Isolate a compromised endpoint
- Block a malicious IP or domain
- Disable a compromised account
- Quarantine a suspicious file

The Attack DNA module compares current evidence against historical cases using shared observables and tags to
identify similar campaigns. Matches include a similarity score, shared traits, and historical evidence references.

## Telemetry Ingestion

The ingestion pipeline is plugin-based:

```text
Upload -> Validate -> Parse -> Normalize -> Evidence Creation -> Database
```

Supported collectors and parsers:

- Sysmon JSON/JSONL/CSV
- Zeek JSON/JSONL/CSV/native TSV
- Suricata EVE JSON/JSONL
- Windows Event Log JSON/JSONL/CSV
- Generic JSON and CSV

Uploads create durable ingestion jobs and immutable evidence records. Parser plugins implement a small contract, so new telemetry sources can be added without changing API handlers.

Queued uploads are stored transactionally in PostgreSQL until the worker verifies their SHA-256 digest and finishes processing. Raw queued payloads are cleared after completion; retained evidence records carry upload and record fingerprints for integrity checks.

## Detection Engine

The detection engine does not create standalone alerts. It creates explainable investigation artifacts:

```text
Evidence -> Observations -> Investigations -> Cases
```

Every generated observation and investigation summary references supporting evidence IDs. The engine includes behavior detection, rule detection, evidence correlation, timeline building, risk scoring, evidence linking, and case linking through shared normalized observables.

Risk scores are deterministic triage scores, not calibrated breach probabilities. Signals are capped by behavior category, repeated runs are idempotent for observations and relationships, inactive evidence versions are excluded, and generic network telemetry alone is not treated as malicious.

## Threat Hunting Graph

CYBERHUNTER integrates with Neo4j as an actual graph database. Cases, investigations, evidence, and extracted observables are synchronized into a knowledge graph with typed nodes such as Host, User, IP, Domain, Process, File, Registry, Investigation, and Case. Relationships include executed, downloaded, connected, communicated, created, modified, contains, supports, and indicates.

Graph search supports natural filters such as:

- `case <uuid>`
- `ip 10.0.0.5`
- `host workstation`
- `process powershell`
- `domain example.com`

The frontend Graph view uses these APIs for graph exploration, relationship inspection, hunting search, and campaign grouping.

## Intelligence Layer

The intelligence layer extracts and persists IOCs from evidence content and metadata:

- IP
- Hash
- URL
- Email
- Registry
- Service
- Domain

Observations can be mapped to MITRE ATT&CK techniques when behavior text matches seeded technique patterns. The threat-intelligence plugin framework ships with a deterministic local provider and is structured for future STIX/TAXII providers.

## Enterprise Deployment Layer

CYBERHUNTER includes enterprise deployment primitives:

- Redis-backed caching and queues
- A dedicated background worker for asynchronous jobs
- Elasticsearch advanced search with database fallback
- Prometheus-style metrics at `/metrics`
- Production JSON logging and request IDs
- Role-based dashboards for analysts, hunters, viewers, and administrators
- Report generation in JSON, HTML, and PDF
- Plugin manager for ingestion, intelligence, assistant, and search capabilities
- Safe configuration dashboard that never returns secrets
- Admin audit-trail API

The worker consumes Redis jobs from `cyberhunter:jobs`. Case indexing can be queued through
`POST /api/v1/search/index/cases/{case_id}/queue`.

## Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [Administrator Onboarding](docs/ADMIN_ONBOARDING.md)
- [Plugin Development](docs/PLUGIN_DEVELOPMENT.md)
- [API Documentation](docs/API.md)
- [Release Checklist](docs/RELEASE_CHECKLIST.md)
- Generated OpenAPI artifact: [docs/openapi.json](docs/openapi.json)

## Useful Commands

```bash
docker compose up --build
docker compose exec api alembic revision --autogenerate -m "describe change"
docker compose exec api alembic upgrade head
docker compose exec api pytest
docker compose exec api cyberhunter-export-openapi
docker compose exec web nginx -t
```

## API Versioning

All application endpoints live under `/api/v1`. Future breaking API changes should be introduced under a new version prefix while keeping older versions available during a deprecation window.

## CI/CD

The GitHub Actions workflow in `.github/workflows/ci.yml` is prepared to lint, type-check, test, and build Docker images. Add registry credentials and deployment jobs when the target environment is selected.
