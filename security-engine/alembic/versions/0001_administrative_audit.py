"""Create immutable administrative audit records."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_administrative_audit"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_requests",
        sa.Column("request_id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(256), nullable=False),
        sa.Column("principal_id", sa.String(256), nullable=False),
        sa.Column("session_id", sa.String(256), nullable=False),
        sa.Column("recipient_scope_id", sa.String(256), nullable=False),
        sa.Column("destination_id", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_admin_request_scope",
        "admin_requests",
        [
            "organization_id",
            "principal_id",
            "session_id",
            "recipient_scope_id",
        ],
    )
    op.create_index("ix_admin_request_created", "admin_requests", ["created_at"])
    op.create_table(
        "admin_analyses",
        sa.Column("analysis_id", sa.String(36), primary_key=True),
        sa.Column(
            "request_id", sa.String(36), sa.ForeignKey("admin_requests.request_id"), nullable=False
        ),
        sa.Column("input_id", sa.String(36), nullable=False),
        sa.Column("variant", sa.String(16), nullable=False),
        sa.Column("schema_version", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("text_hash", sa.String(64), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column(
            "result", sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), nullable=False
        ),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_admin_analyses_request_id", "admin_analyses", ["request_id"])
    op.create_index("ix_admin_analyses_input_id", "admin_analyses", ["input_id"])
    op.create_table(
        "admin_decisions",
        sa.Column("decision_id", sa.String(36), primary_key=True),
        sa.Column(
            "request_id", sa.String(36), sa.ForeignKey("admin_requests.request_id"), nullable=False
        ),
        sa.Column(
            "analysis_id",
            sa.String(36),
            sa.ForeignKey("admin_analyses.analysis_id"),
            nullable=False,
        ),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("reason_code", sa.String(80), nullable=False),
        sa.Column("policy_version", sa.String(80), nullable=False),
        sa.Column("original_grade", sa.String(1)),
        sa.Column("effective_grade", sa.String(1)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
    )
    op.create_index("ix_admin_decisions_request_id", "admin_decisions", ["request_id"])
    op.create_table(
        "admin_transmission_events",
        sa.Column("event_id", sa.String(36), primary_key=True),
        sa.Column("attempt_id", sa.String(36), nullable=False),
        sa.Column(
            "request_id", sa.String(36), sa.ForeignKey("admin_requests.request_id"), nullable=False
        ),
        sa.Column("decision_id", sa.String(36), sa.ForeignKey("admin_decisions.decision_id")),
        sa.Column(
            "payload_analysis_id", sa.String(36), sa.ForeignKey("admin_analyses.analysis_id")
        ),
        sa.Column("payload_text_hash", sa.String(64)),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("upstream_status", sa.Integer()),
        sa.Column("actual_recipient_scope_id", sa.String(256)),
        sa.Column("verified_delivery", sa.Boolean(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
    )
    op.create_index(
        "ix_admin_transmission_events_request_id", "admin_transmission_events", ["request_id"]
    )
    op.create_index(
        "ix_admin_transmission_events_attempt_id", "admin_transmission_events", ["attempt_id"]
    )


def downgrade():
    for table in (
        "admin_transmission_events",
        "admin_decisions",
        "admin_analyses",
        "admin_requests",
    ):
        op.drop_table(table)
