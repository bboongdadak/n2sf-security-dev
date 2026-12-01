"""Record a proxy-confirmed non-forward for a DIFC receipt without an analysis."""

import sqlalchemy as sa
from alembic import op

revision = "0007_difc_not_forwarded"
down_revision = "0006_difc_mask_attempts"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_difc_not_forwarded_events",
        sa.Column("event_id", sa.String(36), primary_key=True),
        sa.Column("attempt_id", sa.String(36), nullable=False, unique=True),
        sa.Column(
            "request_id",
            sa.String(36),
            sa.ForeignKey("admin_difc_decisions.request_id"),
            nullable=False,
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
    )
    op.create_index(
        "ix_admin_difc_not_forwarded_events_request_id",
        "admin_difc_not_forwarded_events",
        ["request_id"],
    )


def downgrade():
    op.drop_table("admin_difc_not_forwarded_events")
