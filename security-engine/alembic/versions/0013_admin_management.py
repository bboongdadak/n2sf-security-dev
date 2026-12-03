"""Add institution policy revisions, client heartbeats and evaluation runs."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0013_admin_management"
down_revision = "0012_web_proxy_events"
branch_labels = None
depends_on = None


def upgrade():
    document = sa.JSON().with_variant(JSONB(), "postgresql")
    op.create_table(
        "admin_policy_revisions",
        sa.Column("organization_id", sa.String(256), primary_key=True),
        sa.Column("kind", sa.String(20), primary_key=True),
        sa.Column("revision", sa.Integer(), primary_key=True),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("document", document, nullable=False),
        sa.UniqueConstraint("organization_id", "kind", "version", name="uq_admin_policy_version"),
    )
    op.create_table(
        "admin_client_heartbeats",
        sa.Column("organization_id", sa.String(256), primary_key=True),
        sa.Column("kind", sa.String(12), primary_key=True),
        sa.Column("client_id", sa.String(36), primary_key=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.String(40)),
        sa.Column("protection", sa.String(8)),
    )
    op.create_table(
        "admin_evaluation_runs",
        sa.Column("run_id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("suite_version", sa.String(64), nullable=False),
        sa.Column("results", document, nullable=False),
    )
    op.create_index(
        "ix_admin_evaluation_runs_org_time",
        "admin_evaluation_runs",
        ["organization_id", "created_at"],
    )


def downgrade():
    op.drop_index("ix_admin_evaluation_runs_org_time", table_name="admin_evaluation_runs")
    op.drop_table("admin_evaluation_runs")
    op.drop_table("admin_client_heartbeats")
    op.drop_table("admin_policy_revisions")
