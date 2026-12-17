"""enterprise soc platform models

Revision ID: 202612170001
Revises: 202608300001
Create Date: 2026-12-17 00:01:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "202612170001"
down_revision: str | None = "202608300001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("incident_key", sa.String(length=40), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="new"),
        sa.Column("environment", sa.String(length=32), nullable=False, server_default="live"),
        sa.Column(
            "case_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("cases.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "first_observed_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "last_observed_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("affected_assets", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("related_alert_ids", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("evidence_ids", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("mitre_techniques", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("confidence", sa.Integer(), nullable=False, server_default="50"),
        sa.Column(
            "assigned_to_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("investigation_notes", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("response_actions_summary", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("resolution_details", sa.Text(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_incidents_incident_key", "incidents", ["incident_key"], unique=True)
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_environment", "incidents", ["environment"])
    op.create_index("ix_incidents_case_id", "incidents", ["case_id"])

    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("event_fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "case_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("cases.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "incident_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("incidents.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "evidence_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("evidence.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("environment", sa.String(length=32), nullable=False, server_default="live"),
        sa.Column(
            "classification",
            sa.String(length=40),
            nullable=False,
            server_default="observed_event",
        ),
        sa.Column("attack_category", sa.String(length=64), nullable=False, server_default="other"),
        sa.Column(
            "source_type",
            sa.String(length=64),
            nullable=False,
            server_default="generic_json",
        ),
        sa.Column("detection_source", sa.String(length=160), nullable=False),
        sa.Column(
            "timestamp",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("src_ip", sa.String(length=128), nullable=True),
        sa.Column("dest_ip", sa.String(length=128), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dest_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("username", sa.String(length=255), nullable=True),
        sa.Column("process_name", sa.String(length=255), nullable=True),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column("file_hash", sa.String(length=128), nullable=True),
        sa.Column("mitre_technique_id", sa.String(length=32), nullable=True),
        sa.Column("mitre_tactic", sa.String(length=120), nullable=True),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("risk_explanation", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("evidence_summary", sa.Text(), nullable=False),
        sa.Column("raw_payload", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("normalized_observables", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("response_status", sa.String(length=48), nullable=False, server_default="unreviewed"),
        sa.Column("rule_id", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_security_events_event_fingerprint", "security_events", ["event_fingerprint"], unique=True)
    op.create_index("ix_security_events_timestamp", "security_events", ["timestamp"])
    op.create_index("ix_security_events_severity", "security_events", ["severity"])
    op.create_index("ix_security_events_classification", "security_events", ["classification"])
    op.create_index("ix_security_events_attack_category", "security_events", ["attack_category"])
    op.create_index("ix_security_events_src_ip", "security_events", ["src_ip"])
    op.create_index("ix_security_events_dest_ip", "security_events", ["dest_ip"])
    op.create_index("ix_security_events_hostname", "security_events", ["hostname"])
    op.create_index("ix_security_events_username", "security_events", ["username"])
    op.create_index("ix_security_events_domain", "security_events", ["domain"])
    op.create_index("ix_security_events_file_hash", "security_events", ["file_hash"])
    op.create_index("ix_security_events_case_id", "security_events", ["case_id"])
    op.create_index("ix_security_events_incident_id", "security_events", ["incident_id"])

    op.create_table(
        "response_actions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "incident_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("incidents.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "case_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("cases.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "security_event_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("security_events.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=320), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.String(length=40),
            nullable=False,
            server_default="pending_approval",
        ),
        sa.Column("requires_approval", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column(
            "integration_adapter",
            sa.String(length=120),
            nullable=False,
            server_default="local-policy",
        ),
        sa.Column("execution_mode", sa.String(length=64), nullable=False, server_default="pending"),
        sa.Column("execution_result", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("rollback_payload", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column(
            "requested_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "approved_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "executed_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rolled_back_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
    )
    op.create_index("ix_response_actions_status", "response_actions", ["status"])
    op.create_index("ix_response_actions_incident_id", "response_actions", ["incident_id"])
    op.create_index("ix_response_actions_case_id", "response_actions", ["case_id"])

    op.create_table(
        "response_control_state",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("emergency_stop_active", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column(
            "updated_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )

    op.create_table(
        "saved_hunt_queries",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("query_params", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("is_shared", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column(
            "created_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )

    op.create_table(
        "threat_intel_records",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("ioc_type", sa.String(length=32), nullable=False),
        sa.Column("normalized_value", sa.String(length=600), nullable=False),
        sa.Column("provider", sa.String(length=100), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=False, server_default="unknown"),
        sa.Column("confidence", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("source_reliability", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("attributes", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("raw_response", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_threat_intel_records_lookup", "threat_intel_records", ["ioc_type", "normalized_value", "provider"])

    op.create_table(
        "telemetry_source_health",
        sa.Column("source_name", sa.String(length=100), primary_key=True, nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="healthy"),
        sa.Column("last_ingestion_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_latency_ms", sa.Integer(), nullable=True),
        sa.Column("events_ingested", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("telemetry_source_health")
    op.drop_table("threat_intel_records")
    op.drop_table("saved_hunt_queries")
    op.drop_table("response_control_state")
    op.drop_table("response_actions")
    op.drop_table("security_events")
    op.drop_table("incidents")
