"""Attach local Gemini model evidence to its browser decision receipt."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009_gemini_analyses"
down_revision = "0008_risk_assessments"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_gemini_analyses",
        sa.Column(
            "request_id",
            sa.String(36),
            sa.ForeignKey("admin_browser_server_decisions.request_id"),
            primary_key=True,
        ),
        sa.Column("prompt_digest", sa.String(64), nullable=False),
        sa.Column("model", sa.String(128), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("job_token", sa.String(36), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("error_code", sa.String(48)),
        sa.Column("evidence", sa.JSON().with_variant(postgresql.JSONB(), "postgresql")),
    )


def downgrade():
    op.drop_table("admin_gemini_analyses")
