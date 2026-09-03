"""ingestion and detection engine

Revision ID: 202607110003
Revises: 202607110002
Create Date: 2026-07-11 00:03:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "202607110003"
down_revision: str | None = "202607110002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'telemetrysource') THEN CREATE TYPE telemetrysource AS ENUM ('sysmon', 'zeek', 'suricata', 'windows_event_log', 'generic_json', 'generic_csv'); END IF; END $$;")
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'telemetryformat') THEN CREATE TYPE telemetryformat AS ENUM ('json', 'jsonl', 'csv', 'zeek_tsv'); END IF; END $$;")
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'ingestionstatus') THEN CREATE TYPE ingestionstatus AS ENUM ('queued', 'processing', 'completed', 'failed'); END IF; END $$;")
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'detectiontype') THEN CREATE TYPE detectiontype AS ENUM ('behavior', 'rule', 'correlation'); END IF; END $$;")
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'risklevel') THEN CREATE TYPE risklevel AS ENUM ('low', 'medium', 'high', 'critical'); END IF; END $$;")

    telemetry_source = postgresql.ENUM(
        "sysmon",
        "zeek",
        "suricata",
        "windows_event_log",
        "generic_json",
        "generic_csv",
        name="telemetrysource",
        create_type=False,
    )
    telemetry_format = postgresql.ENUM("json", "jsonl", "csv", "zeek_tsv", name="telemetryformat", create_type=False)
    ingestion_status = postgresql.ENUM(
        "queued", "processing", "completed", "failed", name="ingestionstatus", create_type=False
    )
    detection_type = postgresql.ENUM("behavior", "rule", "correlation", name="detectiontype", create_type=False)
    risk_level = postgresql.ENUM("low", "medium", "high", "critical", name="risklevel", create_type=False)

    op.create_table(
        "telemetry_ingestions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=True),
        sa.Column("source_type", telemetry_source, nullable=False),
        sa.Column("file_format", telemetry_format, nullable=False),
        sa.Column("filename", sa.String(length=260), nullable=False),
        sa.Column("status", ingestion_status, nullable=False),
        sa.Column("total_records", sa.Integer(), server_default="0", nullable=False),
        sa.Column("accepted_records", sa.Integer(), server_default="0", nullable=False),
        sa.Column("rejected_records", sa.Integer(), server_default="0", nullable=False),
        sa.Column("errors", sa.JSON(), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_telemetry_ingestions_status", "telemetry_ingestions", ["status"])

    op.create_table(
        "detection_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("detection_type", detection_type, nullable=False),
        sa.Column("risk_level", risk_level, nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("supporting_evidence_ids", sa.JSON(), nullable=False),
        sa.Column("generated_observation_ids", sa.JSON(), nullable=False),
        sa.Column("generated_investigation_id", sa.Uuid(), nullable=True),
        sa.Column("created_by_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["generated_investigation_id"], ["investigations.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_detection_runs_case_id", "detection_runs", ["case_id"])


def downgrade() -> None:
    op.drop_index("ix_detection_runs_case_id", table_name="detection_runs")
    op.drop_table("detection_runs")
    op.drop_index("ix_telemetry_ingestions_status", table_name="telemetry_ingestions")
    op.drop_table("telemetry_ingestions")
    op.execute("DROP TYPE IF EXISTS risklevel")
    op.execute("DROP TYPE IF EXISTS detectiontype")
    op.execute("DROP TYPE IF EXISTS ingestionstatus")
    op.execute("DROP TYPE IF EXISTS telemetryformat")
    op.execute("DROP TYPE IF EXISTS telemetrysource")
