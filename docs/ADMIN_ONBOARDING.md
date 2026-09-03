# Administrator Onboarding

## Day 0 Tasks

1. Confirm the first admin account can sign in.
2. Create named accounts for analysts and threat hunters.
3. Disable or rotate any bootstrap credential used during installation.
4. Review `/api/v1/enterprise/configuration` for safe runtime settings.
5. Confirm `/api/v1/enterprise/audit` records user, case, evidence, and assistant actions.

## Role Model

- `admin`: manages users, configuration visibility, audit trails, and all investigations.
- `analyst`: creates and updates cases, evidence, observations, and investigations.
- `threat_hunter`: runs hunting, graph, intelligence, detection, and assistant workflows.
- `viewer`: reads cases, evidence, dashboards, and investigation outputs.

## Analyst Workflow

1. Create or select a case.
2. Upload telemetry through the ingestion panel.
3. Run detection to generate observations and investigations.
4. Extract IOCs and map MITRE ATT&CK.
5. Sync the case to Neo4j for relationship hunting.
6. Use the assistant for evidence-cited explanations and defensive recommendations.
7. Generate a report and close the case only after review.

## Security Operations Guidance

The assistant never executes defensive or offensive actions. Recommendations such as isolating endpoints,
blocking domains, disabling accounts, and quarantining files require human approval and separate execution
through approved enterprise controls.

## Development Samples

Sample telemetry is stored under `samples/telemetry/` and can be uploaded through the Ingestion panel:

- `sysmon-powershell.jsonl`
- `suricata-eve.jsonl`
- `zeek-http.json`
