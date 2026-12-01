"""Record browser policy observations without storing message contents."""

import sqlalchemy as sa
from alembic import op

revision = "0003_browser_observations"
down_revision = "0002_analysis_classifications"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_browser_observations",
        sa.Column("request_id", sa.String(36), primary_key=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
    )


def downgrade():
    op.drop_table("admin_browser_observations")
