"""auth and evidence engine

Revision ID: 202607110002
Revises: 202607110001
Create Date: 2026-07-11 00:02:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "202607110002"
down_revision: str | None = "202607110001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
    op.execute("ALTER TYPE userrole ADD VALUE IF NOT EXISTS 'threat_hunter'")

    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'evidencestatus') THEN CREATE TYPE evidencestatus AS ENUM ('active', 'superseded', 'retracted'); END IF; END $$;")
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'evidencerelationshiptype') THEN CREATE TYPE evidencerelationshiptype AS ENUM ('derived_from', 'supports', 'contradicts', 'duplicates', 'references'); END IF; END $$;")
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'observationtype') THEN CREATE TYPE observationtype AS ENUM ('indicator', 'behavior', 'identity', 'asset', 'network', 'note'); END IF; END $$;")
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'investigationstatus') THEN CREATE TYPE investigationstatus AS ENUM ('active', 'paused', 'escalated', 'completed'); END IF; END $$;")

    evidence_status = postgresql.ENUM("active", "superseded", "retracted", name="evidencestatus", create_type=False)
    relationship_type = postgresql.ENUM(
        "derived_from",
        "supports",
        "contradicts",
        "duplicates",
        "references",
        name="evidencerelationshiptype",
        create_type=False,
    )
    observation_type = postgresql.ENUM(
        "indicator",
        "behavior",
        "identity",
        "asset",
        "network",
        "note",
        name="observationtype",
        create_type=False,
    )
    investigation_status = postgresql.ENUM(
        "active",
        "paused",
        "escalated",
        "completed",
        name="investigationstatus",
        create_type=False,
    )

    op.add_column(
        "users",
        sa.Column("failed_login_attempts", sa.Integer(), server_default="0", nullable=False),
    )
    op.add_column("users", sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "users",
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.add_column("cases", sa.Column("assigned_to_id", sa.Uuid(), nullable=True))
    op.add_column("cases", sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("cases", sa.Column("closed_by_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_cases_assigned_to_id_users",
        "cases",
        "users",
        ["assigned_to_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_cases_closed_by_id_users",
        "cases",
        "users",
        ["closed_by_id"],
        ["id"],
        ondelete="SET NULL",
    )

    op.add_column(
        "evidence",
        sa.Column("status", evidence_status, server_default="active", nullable=False),
    )
    op.add_column(
        "evidence",
        sa.Column("metadata", sa.JSON(), server_default=sa.text("'{}'::json"), nullable=False),
    )
    op.add_column(
        "evidence",
        sa.Column("tags", sa.JSON(), server_default=sa.text("'[]'::json"), nullable=False),
    )
    op.add_column(
        "evidence",
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
    )
    op.add_column(
        "evidence",
        sa.Column(
            "version_group_id",
            sa.Uuid(),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
    )
    op.add_column("evidence", sa.Column("previous_version_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_evidence_previous_version_id_evidence",
        "evidence",
        "evidence",
        ["previous_version_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_evidence_version_group_id", "evidence", ["version_group_id"])
    op.create_index("ix_evidence_kind_status", "evidence", ["kind", "status"])

    op.create_table(
        "refresh_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("refresh_token_hash", sa.String(length=255), nullable=False),
        sa.Column("user_agent", sa.String(length=300), nullable=True),
        sa.Column("ip_address", sa.String(length=80), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_refresh_sessions_user_id", "refresh_sessions", ["user_id"])

    op.create_table(
        "password_reset_tokens",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=255), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_password_reset_tokens_user_id", "password_reset_tokens", ["user_id"])

    op.create_table(
        "investigations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=180), nullable=False),
        sa.Column("hypothesis", sa.Text(), nullable=False),
        sa.Column("status", investigation_status, nullable=False),
        sa.Column("lead_id", sa.Uuid(), nullable=True),
        sa.Column("findings", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["lead_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_investigations_case_id", "investigations", ["case_id"])

    op.create_table(
        "observations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=True),
        sa.Column("observation_type", observation_type, nullable=False),
        sa.Column("value", sa.String(length=500), nullable=False),
        sa.Column("source", sa.String(length=240), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_observations_case_id", "observations", ["case_id"])

    op.create_table(
        "evidence_relationships",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("source_evidence_id", sa.Uuid(), nullable=False),
        sa.Column("target_evidence_id", sa.Uuid(), nullable=False),
        sa.Column("relationship_type", relationship_type, nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["source_evidence_id"], ["evidence.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_evidence_id"], ["evidence.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_evidence_relationships_source",
        "evidence_relationships",
        ["source_evidence_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_evidence_relationships_source", table_name="evidence_relationships")
    op.drop_table("evidence_relationships")
    op.drop_index("ix_observations_case_id", table_name="observations")
    op.drop_table("observations")
    op.drop_index("ix_investigations_case_id", table_name="investigations")
    op.drop_table("investigations")
    op.drop_index("ix_password_reset_tokens_user_id", table_name="password_reset_tokens")
    op.drop_table("password_reset_tokens")
    op.drop_index("ix_refresh_sessions_user_id", table_name="refresh_sessions")
    op.drop_table("refresh_sessions")
    op.drop_index("ix_evidence_kind_status", table_name="evidence")
    op.drop_index("ix_evidence_version_group_id", table_name="evidence")
    op.drop_constraint("fk_evidence_previous_version_id_evidence", "evidence")
    op.drop_column("evidence", "previous_version_id")
    op.drop_column("evidence", "version_group_id")
    op.drop_column("evidence", "version")
    op.drop_column("evidence", "tags")
    op.drop_column("evidence", "metadata")
    op.drop_column("evidence", "status")
    op.drop_constraint("fk_cases_closed_by_id_users", "cases")
    op.drop_constraint("fk_cases_assigned_to_id_users", "cases")
    op.drop_column("cases", "closed_by_id")
    op.drop_column("cases", "closed_at")
    op.drop_column("cases", "assigned_to_id")
    op.drop_column("users", "password_changed_at")
    op.drop_column("users", "last_login_at")
    op.drop_column("users", "locked_until")
    op.drop_column("users", "failed_login_attempts")
    op.execute("DROP TYPE IF EXISTS investigationstatus")
    op.execute("DROP TYPE IF EXISTS observationtype")
    op.execute("DROP TYPE IF EXISTS evidencerelationshiptype")
    op.execute("DROP TYPE IF EXISTS evidencestatus")
