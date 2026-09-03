"""durable ingestion queue

Revision ID: 202607190001
Revises: 202607110004
Create Date: 2026-07-19 00:01:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "202607190001"
down_revision: str | None = "202607110004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("telemetry_ingestions", sa.Column("payload", sa.LargeBinary(), nullable=True))
    op.add_column(
        "telemetry_ingestions",
        sa.Column("payload_sha256", sa.String(length=64), server_default="", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("telemetry_ingestions", "payload_sha256")
    op.drop_column("telemetry_ingestions", "payload")
