"""Persist organization users and their LLM sessions, retaining historical request IDs."""

import sqlalchemy as sa
from alembic import op

from security_engine.storage.admin_identity_0014 import install_objects, uninstall

revision = "0014_admin_identities"
down_revision = "0013_admin_management"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "admin_users",
        sa.Column("organization_id", sa.String(256), primary_key=True),
        sa.Column("principal_id", sa.String(256), primary_key=True),
        sa.Column("display_name", sa.String(256)),
        sa.Column("role", sa.String(16)),
        sa.CheckConstraint("role IN ('user', 'administrator')", name="ck_admin_users_role"),
    )
    op.create_table(
        "admin_llm_sessions",
        sa.Column("organization_id", sa.String(256), primary_key=True),
        sa.Column("principal_id", sa.String(256), primary_key=True),
        sa.Column("session_id", sa.String(256), primary_key=True),
        sa.Column("first_request_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_request_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "principal_id"],
            ["admin_users.organization_id", "admin_users.principal_id"],
        ),
    )
    op.create_table(
        "admin_llm_session_requests",
        sa.Column(
            "request_id",
            sa.String(36),
            sa.ForeignKey("admin_requests.request_id"),
            primary_key=True,
        ),
        sa.Column("organization_id", sa.String(256), nullable=False),
        sa.Column("principal_id", sa.String(256), nullable=False),
        sa.Column("session_id", sa.String(256), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "principal_id", "session_id"],
            [
                "admin_llm_sessions.organization_id",
                "admin_llm_sessions.principal_id",
                "admin_llm_sessions.session_id",
            ],
        ),
    )
    op.create_index(
        "ix_admin_session_request_scope",
        "admin_llm_session_requests",
        ["organization_id", "principal_id", "session_id"],
    )
    # CREATE TRIGGER obtains a writer-conflicting lock before the backfill begins.
    install_objects(op.get_context().dialect.name, op.execute)


def downgrade():
    uninstall(op.get_context().dialect.name, op.execute)
    op.drop_table("admin_llm_session_requests")
    op.drop_table("admin_llm_sessions")
    op.drop_table("admin_users")
