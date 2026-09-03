# CYBERHUNTER 1.0 Release Checklist

## Architecture

- [x] Versioned API under `/api/v1`
- [x] Evidence-centric case, evidence, observation, and investigation model
- [x] Plugin-based telemetry ingestion
- [x] Detection creates observations and investigations, not standalone alerts
- [x] Neo4j graph integration
- [x] IOC and MITRE ATT&CK intelligence layer
- [x] Evidence-cited AI investigation assistant
- [x] Enterprise dashboard, audit, search, metrics, and configuration APIs

## Security

- [x] JWT access tokens
- [x] Rotating opaque refresh sessions
- [x] BCrypt password hashing
- [x] RBAC
- [x] Account lockout
- [x] Password reset token architecture
- [x] Redis-backed rate limiting
- [x] Security headers on API and web
- [x] Audit logging for mutating operations
- [x] No assistant offensive action execution

## Deployment

- [x] Docker Compose deployment
- [x] PostgreSQL, Redis, Neo4j, Elasticsearch, API, worker, and web services
- [x] Non-root runtime users for API and web containers
- [x] Health checks
- [x] Optional seed profile
- [x] Generated OpenAPI artifact

## Verification

- [x] Backend API tests
- [x] OpenAPI route coverage test
- [x] Ruff linting
- [x] Python compile check
- [ ] Frontend production build in this workstation environment

The frontend build is expected to run inside Docker. The local workstation used for this pass has `node.exe`
but does not provide `npm`, so local frontend build verification must be performed through Docker or an
npm-equipped environment.
