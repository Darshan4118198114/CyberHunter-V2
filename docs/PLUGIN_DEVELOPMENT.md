# Plugin Development

CYBERHUNTER is plugin-oriented at the ingestion and intelligence layers.

## Ingestion Parser Contract

Implement `TelemetryParser` from `cyberhunter.ingestion.contracts`.

Required parser fields:

- `name`
- `source_type`
- `supported_formats`
- `description`

Required behavior:

1. Validate raw uploaded records.
2. Parse source-specific fields.
3. Normalize fields into `NormalizedTelemetry`.
4. Populate `observables` for graph, detection, assistant, and intelligence modules.

Register the parser in `cyberhunter.ingestion.registry.ParserRegistry`.

## Threat Intelligence Contract

Implement `ThreatIntelPlugin` from `cyberhunter.intelligence.plugins`.

Required behavior:

1. Declare supported IOC types.
2. Enrich without mutating external systems.
3. Return provider, risk, confidence, and attributes.
4. Keep STIX/TAXII integrations read-only unless a future connector explicitly supports publishing.

## Safety Requirements

- Plugins must not execute offensive actions.
- Plugins must not call arbitrary shell commands.
- Plugins must not store secrets in code.
- Plugin output must cite evidence or IOC context where applicable.
- Parser failures must be captured as ingestion errors, not uncaught exceptions.

## Test Expectations

Every new plugin should add:

- A parser/enrichment unit test.
- An API integration test if it is exposed through existing endpoints.
- A negative validation test for malformed input.
