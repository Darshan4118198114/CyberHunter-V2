-- CyberHunter target relational reference schema.
-- This is an architecture artifact, not a drop-in production migration.
-- Raw telemetry and large evidence bodies belong in WORM object storage, not PostgreSQL.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS tenancy;
CREATE SCHEMA IF NOT EXISTS assets;
CREATE SCHEMA IF NOT EXISTS ingestion;
CREATE SCHEMA IF NOT EXISTS cases;
CREATE SCHEMA IF NOT EXISTS detection;
CREATE SCHEMA IF NOT EXISTS intel;
CREATE SCHEMA IF NOT EXISTS response;
CREATE SCHEMA IF NOT EXISTS ai;
CREATE SCHEMA IF NOT EXISTS platform;

CREATE TABLE tenancy.organization (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'closed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenancy.tenant (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES tenancy.organization(id),
    slug text NOT NULL UNIQUE,
    name text NOT NULL,
    deployment_mode text NOT NULL CHECK (deployment_mode IN ('dedicated', 'shared', 'mssp')),
    data_region text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended', 'offboarding')),
    row_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenancy.site (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    code text NOT NULL,
    name text NOT NULL,
    timezone text NOT NULL,
    criticality text NOT NULL CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, code)
);

CREATE TABLE tenancy.subject (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    issuer text NOT NULL,
    external_subject text NOT NULL,
    email text,
    display_name text NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('human', 'service', 'support')),
    status text NOT NULL CHECK (status IN ('active', 'disabled')),
    last_authenticated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, issuer, external_subject)
);

CREATE TABLE tenancy.membership (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    subject_id uuid NOT NULL,
    site_id uuid,
    role_key text NOT NULL,
    conditions jsonb NOT NULL DEFAULT '{}'::jsonb,
    valid_from timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    created_by uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, subject_id, site_id, role_key),
    FOREIGN KEY (tenant_id, subject_id) REFERENCES tenancy.subject(tenant_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES tenancy.site(tenant_id, id)
);

CREATE TABLE assets.asset (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    site_id uuid,
    canonical_name text NOT NULL,
    asset_type text NOT NULL,
    owner_subject_id uuid,
    zone text,
    clinical_criticality text NOT NULL DEFAULT 'unknown'
        CHECK (clinical_criticality IN ('unknown', 'low', 'medium', 'high', 'life_safety')),
    status text NOT NULL CHECK (status IN ('active', 'inactive', 'retired', 'unknown')),
    first_seen_at timestamptz,
    last_seen_at timestamptz,
    source_confidence numeric(5,4),
    attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
    row_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES tenancy.site(tenant_id, id),
    FOREIGN KEY (tenant_id, owner_subject_id) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE INDEX asset_tenant_site_type_idx ON assets.asset (tenant_id, site_id, asset_type);
CREATE INDEX asset_tenant_last_seen_idx ON assets.asset (tenant_id, last_seen_at DESC);

CREATE TABLE assets.asset_identifier (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    asset_id uuid NOT NULL,
    identifier_type text NOT NULL,
    normalized_value text NOT NULL,
    valid_from timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    confidence numeric(5,4) NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    source_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, identifier_type, normalized_value, valid_from),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets.asset(tenant_id, id)
);

CREATE TABLE assets.clinical_profile (
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    asset_id uuid NOT NULL,
    manufacturer text,
    model text,
    firmware_version text,
    modality text,
    clinical_service text,
    patch_constraints text,
    maintenance_window text,
    patient_safety_notes text,
    phi_exposure text NOT NULL DEFAULT 'unknown'
        CHECK (phi_exposure IN ('unknown', 'none', 'metadata', 'clinical_payload')),
    active_collection_permitted boolean NOT NULL DEFAULT false,
    approval_reference text,
    reviewed_at timestamptz,
    reviewed_by uuid,
    PRIMARY KEY (tenant_id, asset_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets.asset(tenant_id, id),
    FOREIGN KEY (tenant_id, reviewed_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE assets.asset_relationship (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    source_asset_id uuid NOT NULL,
    target_asset_id uuid NOT NULL,
    relationship_type text NOT NULL,
    valid_from timestamptz NOT NULL,
    valid_until timestamptz,
    confidence numeric(5,4) NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    provenance jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, source_asset_id) REFERENCES assets.asset(tenant_id, id),
    FOREIGN KEY (tenant_id, target_asset_id) REFERENCES assets.asset(tenant_id, id),
    CHECK (source_asset_id <> target_asset_id)
);

CREATE TABLE ingestion.data_source (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    site_id uuid,
    source_type text NOT NULL,
    name text NOT NULL,
    trust_tier text NOT NULL CHECK (trust_tier IN ('untrusted', 'standard', 'trusted', 'verified')),
    required_for_coverage boolean NOT NULL DEFAULT false,
    expected_heartbeat_seconds integer NOT NULL CHECK (expected_heartbeat_seconds > 0),
    status text NOT NULL CHECK (status IN ('enabled', 'disabled', 'degraded')),
    configuration_ref text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name),
    FOREIGN KEY (tenant_id, site_id) REFERENCES tenancy.site(tenant_id, id)
);

CREATE TABLE ingestion.collector (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    source_id uuid NOT NULL,
    workload_identity text NOT NULL,
    software_version text NOT NULL,
    config_version text NOT NULL,
    config_signature text NOT NULL,
    status text NOT NULL CHECK (status IN ('enrolling', 'active', 'degraded', 'revoked')),
    last_heartbeat_at timestamptz,
    spool_bytes bigint NOT NULL DEFAULT 0 CHECK (spool_bytes >= 0),
    clock_offset_ms bigint,
    health jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, workload_identity),
    FOREIGN KEY (tenant_id, source_id) REFERENCES ingestion.data_source(tenant_id, id)
);

CREATE TABLE ingestion.ingestion_batch (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    source_id uuid NOT NULL,
    collector_id uuid,
    idempotency_key text NOT NULL,
    raw_object_uri text NOT NULL,
    raw_object_version text NOT NULL,
    sha256 char(64) NOT NULL,
    byte_count bigint NOT NULL CHECK (byte_count >= 0),
    status text NOT NULL CHECK (status IN ('accepted', 'processing', 'completed', 'quarantined', 'failed')),
    first_sequence text,
    last_sequence text,
    record_count bigint,
    quarantine_reason text,
    accepted_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, source_id, idempotency_key),
    FOREIGN KEY (tenant_id, source_id) REFERENCES ingestion.data_source(tenant_id, id),
    FOREIGN KEY (tenant_id, collector_id) REFERENCES ingestion.collector(tenant_id, id)
);

CREATE TABLE cases.case_record (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    site_id uuid,
    case_number text NOT NULL,
    title text NOT NULL,
    description text NOT NULL,
    status text NOT NULL CHECK (status IN ('open', 'contained', 'monitoring', 'closed', 'archived')),
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    owner_subject_id uuid,
    created_by uuid NOT NULL,
    closed_at timestamptz,
    row_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, case_number),
    FOREIGN KEY (tenant_id, site_id) REFERENCES tenancy.site(tenant_id, id),
    FOREIGN KEY (tenant_id, owner_subject_id) REFERENCES tenancy.subject(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE INDEX case_tenant_status_updated_idx
    ON cases.case_record (tenant_id, status, updated_at DESC);

CREATE TABLE cases.case_member (
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    case_id uuid NOT NULL,
    subject_id uuid NOT NULL,
    access_level text NOT NULL CHECK (access_level IN ('read', 'contribute', 'manage')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, subject_id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, subject_id) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE cases.hypothesis (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    case_id uuid NOT NULL,
    statement text NOT NULL,
    status text NOT NULL CHECK (status IN ('proposed', 'testing', 'supported', 'contradicted', 'unknown', 'closed')),
    confidence numeric(5,4) CHECK (confidence BETWEEN 0 AND 1),
    confidence_rationale text,
    created_by uuid NOT NULL,
    row_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE cases.evidence_item (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    case_id uuid NOT NULL,
    evidence_number text NOT NULL,
    kind text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'superseded', 'held', 'expired')),
    current_version integer NOT NULL CHECK (current_version > 0),
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, case_id, evidence_number),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE cases.evidence_manifest (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    previous_manifest_id uuid,
    root_hash char(64) NOT NULL,
    manifest_object_uri text NOT NULL,
    manifest_object_version text NOT NULL,
    signature_algorithm text NOT NULL,
    signature_key_id text NOT NULL,
    signature bytea NOT NULL,
    signed_at timestamptz NOT NULL,
    external_ledger_sequence text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, previous_manifest_id) REFERENCES cases.evidence_manifest(tenant_id, id)
);

CREATE TABLE cases.evidence_version (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    evidence_id uuid NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    previous_version_id uuid,
    object_uri text NOT NULL,
    object_version text NOT NULL,
    sha256 char(64) NOT NULL,
    byte_count bigint NOT NULL CHECK (byte_count >= 0),
    media_type text NOT NULL,
    encryption_key_ref text NOT NULL,
    manifest_id uuid NOT NULL,
    source_id uuid,
    parser_id text,
    parser_version text,
    schema_family text,
    schema_version text,
    observed_at timestamptz,
    event_time_uncertainty_ms bigint,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, evidence_id, version),
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES cases.evidence_item(tenant_id, id),
    FOREIGN KEY (tenant_id, previous_version_id) REFERENCES cases.evidence_version(tenant_id, id),
    FOREIGN KEY (tenant_id, manifest_id) REFERENCES cases.evidence_manifest(tenant_id, id),
    FOREIGN KEY (tenant_id, source_id) REFERENCES ingestion.data_source(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE cases.observation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    case_id uuid NOT NULL,
    evidence_version_id uuid,
    hypothesis_id uuid,
    observation_type text NOT NULL,
    value text NOT NULL,
    occurred_at timestamptz NOT NULL,
    confidence numeric(5,4) CHECK (confidence BETWEEN 0 AND 1),
    provenance jsonb NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, evidence_version_id) REFERENCES cases.evidence_version(tenant_id, id),
    FOREIGN KEY (tenant_id, hypothesis_id) REFERENCES cases.hypothesis(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE cases.evidence_relation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    source_evidence_id uuid NOT NULL,
    target_evidence_id uuid NOT NULL,
    relationship_type text NOT NULL,
    supports_hypothesis_id uuid,
    rationale text NOT NULL,
    confidence numeric(5,4) CHECK (confidence BETWEEN 0 AND 1),
    valid_from timestamptz,
    valid_until timestamptz,
    provenance jsonb NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, source_evidence_id) REFERENCES cases.evidence_item(tenant_id, id),
    FOREIGN KEY (tenant_id, target_evidence_id) REFERENCES cases.evidence_item(tenant_id, id),
    FOREIGN KEY (tenant_id, supports_hypothesis_id) REFERENCES cases.hypothesis(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES tenancy.subject(tenant_id, id),
    CHECK (source_evidence_id <> target_evidence_id)
);

CREATE TABLE cases.retention_policy (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    data_class text NOT NULL,
    jurisdiction text NOT NULL,
    retention_days integer NOT NULL CHECK (retention_days > 0),
    deletion_mode text NOT NULL CHECK (deletion_mode IN ('expire', 'cryptographic_erase', 'manual_review')),
    policy_version integer NOT NULL,
    approved_by uuid NOT NULL,
    active_from timestamptz NOT NULL,
    active_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, data_class, jurisdiction, policy_version),
    FOREIGN KEY (tenant_id, approved_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE cases.legal_hold (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    case_id uuid,
    evidence_id uuid,
    reason text NOT NULL,
    authority_reference text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'released')),
    placed_by uuid NOT NULL,
    placed_at timestamptz NOT NULL DEFAULT now(),
    released_by uuid,
    released_at timestamptz,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES cases.evidence_item(tenant_id, id),
    FOREIGN KEY (tenant_id, placed_by) REFERENCES tenancy.subject(tenant_id, id),
    FOREIGN KEY (tenant_id, released_by) REFERENCES tenancy.subject(tenant_id, id),
    CHECK (case_id IS NOT NULL OR evidence_id IS NOT NULL)
);

CREATE TABLE detection.detection_rule (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    rule_key text NOT NULL,
    name text NOT NULL,
    owner_subject_id uuid NOT NULL,
    status text NOT NULL CHECK (status IN ('draft', 'active', 'deprecated', 'retired')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, rule_key),
    FOREIGN KEY (tenant_id, owner_subject_id) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE detection.detection_rule_version (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    rule_id uuid NOT NULL,
    semantic_version text NOT NULL,
    content jsonb NOT NULL,
    content_sha256 char(64) NOT NULL,
    signature text NOT NULL,
    required_sources jsonb NOT NULL,
    attack_mapping jsonb NOT NULL DEFAULT '[]'::jsonb,
    performance_budget_ms integer NOT NULL,
    promotion_state text NOT NULL
        CHECK (promotion_state IN ('draft', 'test', 'reviewed', 'signed', 'shadow', 'canary', 'general', 'retired')),
    approved_by uuid,
    approved_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, rule_id, semantic_version),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES detection.detection_rule(tenant_id, id),
    FOREIGN KEY (tenant_id, approved_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE detection.finding (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    site_id uuid,
    case_id uuid,
    asset_id uuid,
    rule_version_id uuid NOT NULL,
    status text NOT NULL CHECK (status IN ('open', 'triaged', 'benign', 'confirmed', 'closed')),
    title text NOT NULL,
    earliest_at timestamptz NOT NULL,
    latest_at timestamptz NOT NULL,
    evidence_confidence numeric(5,4) NOT NULL CHECK (evidence_confidence BETWEEN 0 AND 1),
    threat_likelihood numeric(5,4) CHECK (threat_likelihood BETWEEN 0 AND 1),
    business_impact numeric(5,4) NOT NULL CHECK (business_impact BETWEEN 0 AND 1),
    priority text NOT NULL CHECK (priority IN ('informational', 'low', 'medium', 'high', 'critical')),
    score_components jsonb NOT NULL,
    input_offsets jsonb NOT NULL,
    content_sha256 char(64) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES tenancy.site(tenant_id, id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets.asset(tenant_id, id),
    FOREIGN KEY (tenant_id, rule_version_id) REFERENCES detection.detection_rule_version(tenant_id, id),
    CHECK (latest_at >= earliest_at)
);

CREATE INDEX finding_tenant_status_priority_idx
    ON detection.finding (tenant_id, status, priority, latest_at DESC);

CREATE TABLE detection.finding_evidence (
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    finding_id uuid NOT NULL,
    evidence_version_id uuid NOT NULL,
    evidence_role text NOT NULL CHECK (evidence_role IN ('supporting', 'contradicting', 'context')),
    contribution numeric(7,6),
    rationale text NOT NULL,
    PRIMARY KEY (tenant_id, finding_id, evidence_version_id, evidence_role),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES detection.finding(tenant_id, id),
    FOREIGN KEY (tenant_id, evidence_version_id) REFERENCES cases.evidence_version(tenant_id, id)
);

CREATE TABLE detection.suppression (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    rule_id uuid NOT NULL,
    scope jsonb NOT NULL,
    reason text NOT NULL,
    created_by uuid NOT NULL,
    approved_by uuid NOT NULL,
    starts_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES detection.detection_rule(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES tenancy.subject(tenant_id, id),
    FOREIGN KEY (tenant_id, approved_by) REFERENCES tenancy.subject(tenant_id, id),
    CHECK (expires_at > starts_at)
);

CREATE TABLE detection.analyst_feedback (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    finding_id uuid NOT NULL,
    disposition text NOT NULL,
    reason_code text NOT NULL,
    notes text,
    analyst_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES detection.finding(tenant_id, id),
    FOREIGN KEY (tenant_id, analyst_id) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE intel.intel_source (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    name text NOT NULL,
    source_type text NOT NULL CHECK (source_type IN ('taxii', 'misp', 'file', 'api', 'analyst')),
    reliability text NOT NULL,
    default_marking jsonb NOT NULL,
    license_reference text NOT NULL,
    status text NOT NULL CHECK (status IN ('quarantine', 'active', 'suspended', 'retired')),
    last_success_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE intel.intel_object (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    source_id uuid NOT NULL,
    stix_id text,
    object_type text NOT NULL,
    canonical_value text,
    confidence numeric(5,4) CHECK (confidence BETWEEN 0 AND 1),
    marking jsonb NOT NULL,
    valid_from timestamptz,
    valid_until timestamptz,
    revoked boolean NOT NULL DEFAULT false,
    object_body jsonb NOT NULL,
    content_sha256 char(64) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE NULLS NOT DISTINCT (tenant_id, source_id, stix_id, content_sha256),
    FOREIGN KEY (tenant_id, source_id) REFERENCES intel.intel_source(tenant_id, id)
);

CREATE TABLE intel.sighting (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    intel_object_id uuid NOT NULL,
    evidence_version_id uuid,
    asset_id uuid,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    count bigint NOT NULL DEFAULT 1 CHECK (count > 0),
    assessment text NOT NULL CHECK (assessment IN ('unreviewed', 'benign', 'suspicious', 'confirmed', 'unknown')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, intel_object_id) REFERENCES intel.intel_object(tenant_id, id),
    FOREIGN KEY (tenant_id, evidence_version_id) REFERENCES cases.evidence_version(tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets.asset(tenant_id, id),
    CHECK (last_seen_at >= first_seen_at)
);

CREATE TABLE response.response_request (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    case_id uuid NOT NULL,
    target_asset_id uuid,
    action_type text NOT NULL,
    adapter_key text NOT NULL,
    requested_parameters jsonb NOT NULL,
    clinical_target boolean NOT NULL DEFAULT false,
    status text NOT NULL
        CHECK (status IN ('draft', 'dry_run', 'pending_approval', 'approved', 'executing', 'succeeded', 'failed', 'rolled_back', 'expired', 'denied')),
    dry_run_result jsonb,
    policy_version text NOT NULL,
    requested_by uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    row_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, target_asset_id) REFERENCES assets.asset(tenant_id, id),
    FOREIGN KEY (tenant_id, requested_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE response.response_approval (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    response_request_id uuid NOT NULL,
    approver_id uuid NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved', 'denied')),
    role_at_decision text NOT NULL,
    parameters_sha256 char(64) NOT NULL,
    reason text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, response_request_id, approver_id),
    FOREIGN KEY (tenant_id, response_request_id) REFERENCES response.response_request(tenant_id, id),
    FOREIGN KEY (tenant_id, approver_id) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE response.response_execution (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    response_request_id uuid NOT NULL,
    execution_attempt integer NOT NULL CHECK (execution_attempt > 0),
    credential_lease_ref text NOT NULL,
    adapter_version text NOT NULL,
    request_sha256 char(64) NOT NULL,
    result jsonb,
    started_at timestamptz NOT NULL,
    completed_at timestamptz,
    rollback_execution_id uuid,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, response_request_id, execution_attempt),
    FOREIGN KEY (tenant_id, response_request_id) REFERENCES response.response_request(tenant_id, id),
    FOREIGN KEY (tenant_id, rollback_execution_id) REFERENCES response.response_execution(tenant_id, id)
);

CREATE TABLE ai.ai_run (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    case_id uuid NOT NULL,
    requested_by uuid NOT NULL,
    use_case text NOT NULL,
    model_id text NOT NULL,
    model_version text NOT NULL,
    prompt_version text NOT NULL,
    retrieval_config_version text NOT NULL,
    corpus_snapshot text NOT NULL,
    status text NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'abstained', 'failed', 'blocked')),
    abstention_reason text,
    output_object_uri text,
    output_sha256 char(64),
    evaluation_flags jsonb NOT NULL DEFAULT '[]'::jsonb,
    started_at timestamptz,
    completed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases.case_record(tenant_id, id),
    FOREIGN KEY (tenant_id, requested_by) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE ai.ai_citation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    ai_run_id uuid NOT NULL,
    claim_index integer NOT NULL CHECK (claim_index >= 0),
    evidence_version_id uuid,
    runbook_object_uri text,
    runbook_version text,
    quoted_sha256 char(64) NOT NULL,
    entailment_score numeric(5,4) CHECK (entailment_score BETWEEN 0 AND 1),
    authorization_decision_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, ai_run_id, claim_index, quoted_sha256),
    FOREIGN KEY (tenant_id, ai_run_id) REFERENCES ai.ai_run(tenant_id, id),
    FOREIGN KEY (tenant_id, evidence_version_id) REFERENCES cases.evidence_version(tenant_id, id),
    CHECK (evidence_version_id IS NOT NULL OR runbook_object_uri IS NOT NULL)
);

CREATE TABLE platform.idempotency_record (
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    actor_id uuid NOT NULL,
    route_key text NOT NULL,
    idempotency_key text NOT NULL,
    request_sha256 char(64) NOT NULL,
    response_status integer,
    response_ref text,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, actor_id, route_key, idempotency_key),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE TABLE platform.outbox_event (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    aggregate_type text NOT NULL,
    aggregate_id uuid NOT NULL,
    aggregate_version bigint NOT NULL,
    event_type text NOT NULL,
    event_version integer NOT NULL,
    payload jsonb NOT NULL,
    trace_id text,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    publish_attempts integer NOT NULL DEFAULT 0,
    last_error text,
    UNIQUE (tenant_id, aggregate_type, aggregate_id, aggregate_version, event_type)
);

CREATE INDEX outbox_unpublished_idx
    ON platform.outbox_event (occurred_at)
    WHERE published_at IS NULL;

CREATE TABLE platform.projection_checkpoint (
    projection_key text NOT NULL,
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    partition_key text NOT NULL,
    source_offset text NOT NULL,
    projection_version text NOT NULL,
    last_event_id uuid,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (projection_key, tenant_id, partition_key)
);

CREATE TABLE platform.audit_event (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenancy.tenant(id),
    sequence_no bigint NOT NULL,
    occurred_at timestamptz NOT NULL,
    actor_id uuid,
    actor_type text NOT NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id text,
    decision text,
    request_id text,
    trace_id text,
    source_ip inet,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    previous_hash char(64),
    event_hash char(64) NOT NULL,
    ledger_sequence text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, sequence_no),
    UNIQUE (tenant_id, event_hash),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES tenancy.subject(tenant_id, id)
);

CREATE INDEX audit_tenant_occurred_idx
    ON platform.audit_event (tenant_id, occurred_at DESC);

-- Representative tenant RLS pattern. Apply to every tenant-owned table above.
ALTER TABLE tenancy.site ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancy.site FORCE ROW LEVEL SECURITY;
CREATE POLICY site_tenant_isolation ON tenancy.site
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE cases.case_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE cases.case_record FORCE ROW LEVEL SECURITY;
CREATE POLICY case_tenant_isolation ON cases.case_record
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE cases.evidence_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE cases.evidence_item FORCE ROW LEVEL SECURITY;
CREATE POLICY evidence_tenant_isolation ON cases.evidence_item
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE detection.finding ENABLE ROW LEVEL SECURITY;
ALTER TABLE detection.finding FORCE ROW LEVEL SECURITY;
CREATE POLICY finding_tenant_isolation ON detection.finding
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE platform.audit_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.audit_event FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_tenant_isolation ON platform.audit_event
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- Production migrations must:
-- 1. apply equivalent forced RLS to every tenant-owned table;
-- 2. use separate non-owner application, migration, backup, and audit roles;
-- 3. revoke public schema/table privileges;
-- 4. partition high-volume audit/outbox tables by time and, where justified, tenant;
-- 5. add immutable-field triggers or custody-service-only grants for evidence manifests/versions;
-- 6. test every composite foreign key and RLS policy with two or more tenants.
