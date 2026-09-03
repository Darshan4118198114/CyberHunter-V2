"""port intelligence engine

Revision ID: 202608300001
Revises: 202607190001
Create Date: 2026-08-30 00:01:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "202608300001"
down_revision: str | None = "202607190001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "hosts",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("os_type", sa.String(length=64), nullable=False, server_default="unknown"),
        sa.Column("os_release", sa.String(length=128), nullable=False, server_default="unknown"),
        sa.Column("ip_addresses", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("agent_version", sa.String(length=64), nullable=False, server_default="1.0.0"),
        sa.Column("role", sa.String(length=64), nullable=True),
        sa.Column("metadata", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_hosts_hostname", "hosts", ["hostname"])

    op.create_table(
        "port_observations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("host_id", sa.Uuid(as_uuid=True), sa.ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("address", sa.String(length=128), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("ip_version", sa.Integer(), nullable=False, server_default="4"),
        sa.Column("state", sa.String(length=32), nullable=False, server_default="listening"),
        sa.Column("process_id", sa.Integer(), nullable=True),
        sa.Column("process_name", sa.String(length=255), nullable=False, server_default="UNKNOWN"),
        sa.Column("executable_path", sa.String(length=1024), nullable=True),
        sa.Column("process_user", sa.String(length=255), nullable=True),
        sa.Column("parent_process", sa.String(length=255), nullable=True),
        sa.Column("service_name", sa.String(length=128), nullable=False, server_default="UNKNOWN"),
        sa.Column("service_confidence", sa.String(length=32), nullable=False, server_default="unknown"),
        sa.Column("service_version", sa.String(length=128), nullable=True),
        sa.Column("exposure", sa.String(length=32), nullable=False, server_default="unknown"),
        sa.Column("risk_level", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("risk_reasons", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("baseline_status", sa.String(length=32), nullable=False, server_default="unclassified"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_port_observations_host_id", "port_observations", ["host_id"])
    op.create_index("ix_port_observations_port", "port_observations", ["port"])

    op.create_table(
        "port_baselines",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("host_id", sa.Uuid(as_uuid=True), sa.ForeignKey("hosts.id", ondelete="CASCADE"), nullable=True),
        sa.Column("role", sa.String(length=64), nullable=True),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("address_pattern", sa.String(length=128), nullable=True),
        sa.Column("process_name_pattern", sa.String(length=255), nullable=True),
        sa.Column("service_name", sa.String(length=128), nullable=True),
        sa.Column("is_allowed", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_port_baselines_host_id", "port_baselines", ["host_id"])

    op.create_table(
        "port_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("host_id", sa.Uuid(as_uuid=True), sa.ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("address", sa.String(length=128), nullable=False),
        sa.Column("process_name", sa.String(length=255), nullable=False, server_default="UNKNOWN"),
        sa.Column("process_id", sa.Integer(), nullable=True),
        sa.Column("service_name", sa.String(length=128), nullable=False, server_default="UNKNOWN"),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("old_value", sa.JSON(), nullable=True),
        sa.Column("new_value", sa.JSON(), nullable=True),
        sa.Column("details", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("event_time", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_port_events_host_id", "port_events", ["host_id"])

    op.create_table(
        "port_alerts",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("host_id", sa.Uuid(as_uuid=True), sa.ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_id", sa.Uuid(as_uuid=True), sa.ForeignKey("port_events.id", ondelete="SET NULL"), nullable=True),
        sa.Column("alert_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("is_acknowledged", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("acknowledged_by_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_port_alerts_host_id", "port_alerts", ["host_id"])


def downgrade() -> None:
    op.drop_table("port_alerts")
    op.drop_table("port_events")
    op.drop_table("port_baselines")
    op.drop_table("port_observations")
    op.drop_table("hosts")
