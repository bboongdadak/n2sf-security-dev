"""Correlate network observations with the original browser policy request."""

import sqlalchemy as sa
from alembic import op

revision = "0012_web_proxy_events"
down_revision = "0011_browser_notice_links"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_web_proxy_events",
        sa.Column(
            "request_id",
            sa.String(36),
            sa.ForeignKey("admin_browser_server_decisions.request_id"),
            primary_key=True,
        ),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("upstream_status", sa.Integer(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
    )


def downgrade():
    op.drop_table("admin_web_proxy_events")
