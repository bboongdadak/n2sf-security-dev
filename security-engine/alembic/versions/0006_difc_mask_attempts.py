"""Persist the three DIFC masking slots across audit service restarts."""

import sqlalchemy as sa
from alembic import op

revision = "0006_difc_mask_attempts"
down_revision = "0005_browser_decision_links"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_difc_mask_attempts",
        sa.Column("request_id", sa.String(36), primary_key=True),
        sa.Column("ordinal", sa.Integer(), primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
    )


def downgrade():
    op.drop_table("admin_difc_mask_attempts")
