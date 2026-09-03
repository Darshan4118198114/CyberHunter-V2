# CYBERHUNTER Installation Guide

## Prerequisites

- Docker Engine with Docker Compose v2
- 8 GB RAM minimum for local evaluation
- 16 GB RAM recommended when Neo4j and Elasticsearch are both active
- A generated production JWT secret of at least 32 characters

## First Boot

```bash
cp .env.example .env
docker compose up --build
```

Open `http://localhost:8080` and sign in with the configured first superuser.

## Production Configuration

Before using CYBERHUNTER beyond a local workstation:

1. Replace `CH_JWT_SECRET_KEY`.
2. Replace database, Neo4j, Redis, and first-superuser passwords.
3. Set `CH_ENVIRONMENT=production`.
4. Set `CH_CORS_ORIGINS` to the exact browser origins used by analysts.
5. Put Docker volumes on encrypted storage.
6. Put the web service behind TLS.
7. Restrict direct access to PostgreSQL, Redis, Neo4j, and Elasticsearch ports.

## Optional Development Seed

After the core services are healthy, seed a representative case:

```bash
docker compose --profile seed run --rm seed
```

Seeded users:

- `admin@cyberhunter.dev`
- `analyst@cyberhunter.dev`

Seeded data is idempotent and creates a single PowerShell/C2 investigation case.

## Operational Checks

- API liveness: `GET /api/v1/health/live`
- Dependency readiness: `GET /api/v1/health/ready`
- Metrics: `GET /metrics`
- API docs: `GET /docs`
- OpenAPI JSON: `GET /openapi.json`

## Backup Scope

Back up these Docker volumes:

- `postgres-data`
- `redis-data`
- `neo4j-data`
- `elasticsearch-data`

PostgreSQL remains the system of record. Elasticsearch and Neo4j can be rebuilt from database evidence, but
backing them up reduces recovery time.
