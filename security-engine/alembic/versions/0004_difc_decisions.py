"""Preserve DIFC decisions and their verified body-specific analysis links."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004_difc_decisions"
down_revision = "0003_browser_observations"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_difc_decisions",
        sa.Column("request_id", sa.String(36), primary_key=True),
        sa.Column("decision_id", sa.String(36), nullable=False, unique=True),
        sa.Column("destination_id", sa.String(512), nullable=False),
        sa.Column(
            "original_analysis_id", sa.String(36), sa.ForeignKey("admin_analyses.analysis_id")
        ),
        sa.Column(
            "replacement_analysis_id", sa.String(36), sa.ForeignKey("admin_analyses.analysis_id")
        ),
        sa.Column(
            "record", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False
        ),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    op.drop_table("admin_difc_decisions")
