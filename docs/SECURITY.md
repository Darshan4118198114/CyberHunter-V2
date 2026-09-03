# CYBERHUNTER Security and Trust Model

CYBERHUNTER is a defensive investigation aid. Trust should come from verifiable evidence lineage, bounded automation, secure deployment, and analyst review—not from a claim that any security product is infallible.

## Security boundaries

- The browser, uploaded telemetry, proxy headers, plugin output, and external intelligence are untrusted inputs.
- PostgreSQL is the system of record. Redis is a queue and rate-limit dependency; Neo4j and Elasticsearch are derived indexes.
- Access tokens are short lived and tied to a revocable refresh session. Password changes revoke all sessions.
- Viewers are read-only. Analyst, threat-hunter, and admin roles can create investigative artifacts. Only admins can change users and runtime administration data.
- Closed cases and superseded evidence are read-only. Evidence corrections create a new fingerprinted version.
- Assistant recommendations never execute containment and always require human approval.

## Accuracy boundaries

- Detection scores are deterministic triage scores, not probabilities of compromise.
- Local IOC enrichment is explicitly marked `heuristic_unverified`. A syntactically valid IOC is not automatically malicious.
- MITRE mappings and next-step suggestions are hypotheses derived from stored evidence. Validate them against source telemetry and current ATT&CK guidance.
- Campaign and Attack DNA matches indicate shared observables, not attribution.
- Parser confidence describes normalization confidence; it must not be interpreted as maliciousness confidence.

## Production requirements

1. Set `CH_ENVIRONMENT=production`, disable self-registration, and replace every development database, Neo4j, admin, and JWT credential.
2. Set a random `CH_METRICS_BEARER_TOKEN` of at least 32 characters when metrics are enabled.
3. Terminate TLS at a hardened reverse proxy, restrict API and data-service networks, and encrypt database backups.
4. Configure PostgreSQL, Redis, Neo4j, and Elasticsearch authentication and transport encryption appropriate to the target environment. The included Compose file is a localhost-bound development topology.
5. Send audit logs to an append-only external destination and alert on authentication failures, role changes, session revocation, ingestion failures, and worker failures.
6. Define telemetry retention, privacy, and deletion policies before ingesting production data.
7. Run the full CI suite, dependency audit, container scan, threat model review, and an independent penetration test before release.

## Incident response

- Rotate the JWT secret to invalidate all access tokens during a signing-key incident.
- Revoke affected sessions and reset credentials after suspected account compromise.
- Preserve PostgreSQL and audit-log snapshots before rebuilding derived Neo4j or Elasticsearch data.
- Treat an ingestion integrity failure as possible corruption or tampering; do not use the affected records for containment decisions.

Security issues should be reported privately to the deployment owner with reproduction steps, affected version, impact, and relevant request or audit identifiers. Do not include sensitive telemetry in an unencrypted report.
