"""graph and intelligence layer

Revision ID: 202607110004
Revises: 202607110003
Create Date: 2026-07-11 00:04:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "202607110004"
down_revision: str | None = "202607110003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'ioctype') THEN CREATE TYPE ioctype AS ENUM ('ip', 'hash', 'url', 'email', 'registry', 'service', 'domain'); END IF; END $$;")

    ioc_type = postgresql.ENUM(
        "ip",
        "hash",
        "url",
        "email",
        "registry",
        "service",
        "domain",
        name="ioctype",
        create_type=False,
    )

    op.create_table(
        "iocs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("ioc_type", ioc_type, nullable=False),
        sa.Column("value", sa.String(length=600), nullable=False),
        sa.Column("normalized_value", sa.String(length=600), nullable=False),
        sa.Column("source", sa.String(length=160), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=True),
        sa.Column("case_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_iocs_value", "iocs", ["value"])
    op.create_index("ix_iocs_normalized_value", "iocs", ["normalized_value"])
    op.create_index("ix_iocs_type_value", "iocs", ["ioc_type", "normalized_value"])

    op.create_table(
        "mitre_techniques",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("technique_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=180), nullable=False),
        sa.Column("tactic", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("detection_pattern", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("technique_id"),
    )

    op.create_table(
        "observation_mitre_mappings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("observation_id", sa.Uuid(), nullable=False),
        sa.Column("technique_id", sa.Uuid(), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["observation_id"], ["observations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["technique_id"], ["mitre_techniques.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("observation_mitre_mappings")
    op.drop_table("mitre_techniques")
    op.drop_index("ix_iocs_type_value", table_name="iocs")
    op.drop_index("ix_iocs_normalized_value", table_name="iocs")
    op.drop_index("ix_iocs_value", table_name="iocs")
    op.drop_table("iocs")
    op.execute("DROP TYPE IF EXISTS ioctype")
