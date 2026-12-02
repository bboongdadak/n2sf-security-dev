"""Bind an extension's applied outcome to its original local decision."""

import sqlalchemy as sa
from alembic import op

revision = "0010_browser_observation_grants"
down_revision = "0009_gemini_analyses"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_browser_observation_grants",
        sa.Column(
            "decision_request_id",
            sa.String(36),
            sa.ForeignKey("admin_browser_server_decisions.request_id"),
            primary_key=True,
        ),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("observation_id", sa.String(36)),
    )


def downgrade():
    op.drop_table("admin_browser_observation_grants")
