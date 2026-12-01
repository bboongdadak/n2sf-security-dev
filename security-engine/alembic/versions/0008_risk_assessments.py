"""Preserve risk assessments with their exact input analysis."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008_risk_assessments"
down_revision = "0007_difc_not_forwarded"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_risk_assessments",
        sa.Column("assessment_id", sa.String(36), primary_key=True),
        sa.Column(
            "analysis_id",
            sa.String(36),
            sa.ForeignKey("admin_analyses.analysis_id"),
            nullable=False,
        ),
        sa.Column("pending_observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column(
            "result", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False
        ),
    )
    op.create_index(
        "ix_admin_risk_assessments_analysis_id", "admin_risk_assessments", ["analysis_id"]
    )


def downgrade():
    op.drop_table("admin_risk_assessments")
