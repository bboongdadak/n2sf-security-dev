"""Correlate independent server and browser evidence without rewriting historical events."""

import sqlalchemy as sa
from alembic import op

revision = "0005_browser_decision_links"
down_revision = "0004_difc_decisions"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_browser_decision_links",
        sa.Column(
            "observation_id",
            sa.String(36),
            sa.ForeignKey("admin_browser_observations.request_id"),
            primary_key=True,
        ),
        sa.Column("decision_request_id", sa.String(36), nullable=False, index=True),
    )
    op.create_table(
        "admin_browser_server_decisions",
        sa.Column("request_id", sa.String(36), primary_key=True),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("reason_code", sa.String(80), nullable=False),
        sa.Column("policy_id", sa.String(80), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
    )


def downgrade():
    op.drop_table("admin_browser_server_decisions")
    op.drop_table("admin_browser_decision_links")
