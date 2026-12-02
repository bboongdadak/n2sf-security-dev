"""Record the explicit relationship between a blocked request and its notice."""

import sqlalchemy as sa
from alembic import op

revision = "0011_browser_notice_links"
down_revision = "0010_browser_observation_grants"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_browser_notice_links",
        sa.Column("original_decision_request_id", sa.String(36), primary_key=True),
        sa.Column("notice_decision_request_id", sa.String(36), nullable=False, unique=True),
        sa.Column(
            "notice_observation_id",
            sa.String(36),
            sa.ForeignKey("admin_browser_observations.request_id"),
            nullable=False,
            unique=True,
        ),
    )


def downgrade():
    op.drop_table("admin_browser_notice_links")
