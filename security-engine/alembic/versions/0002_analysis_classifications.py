"""Attach versioned classifier recommendations to existing analysis records."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002_analysis_classifications"
down_revision = "0001_administrative_audit"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_classifications",
        sa.Column(
            "analysis_id",
            sa.String(36),
            sa.ForeignKey("admin_analyses.analysis_id"),
            primary_key=True,
        ),
        sa.Column("policy_id", sa.String(64), primary_key=True),
        sa.Column("policy_version", sa.String(64), primary_key=True),
        sa.Column(
            "result", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False
        ),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    op.drop_table("admin_classifications")
