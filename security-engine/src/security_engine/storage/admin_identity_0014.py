"""Revision 0014 data/trigger installation shared by Alembic and local schema setup."""

from sqlalchemy import text

_USER_COLUMNS = "organization_id, principal_id"
_SESSION_COLUMNS = "organization_id, principal_id, session_id"
_LINK_COLUMNS = "request_id, organization_id, principal_id, session_id"
_SESSION_UPDATE = """
    ON CONFLICT (organization_id, principal_id, session_id) DO UPDATE SET
        first_request_at = CASE WHEN excluded.first_request_at < admin_llm_sessions.first_request_at
            THEN excluded.first_request_at ELSE admin_llm_sessions.first_request_at END,
        last_request_at = CASE WHEN excluded.last_request_at > admin_llm_sessions.last_request_at
            THEN excluded.last_request_at ELSE admin_llm_sessions.last_request_at END
"""
_ON_INSERT = f"""
    INSERT INTO admin_users ({_USER_COLUMNS}) VALUES (NEW.organization_id, NEW.principal_id)
        ON CONFLICT ({_USER_COLUMNS}) DO NOTHING;
    INSERT INTO admin_llm_sessions ({_SESSION_COLUMNS}, first_request_at, last_request_at)
        VALUES (NEW.organization_id, NEW.principal_id, NEW.session_id,
                NEW.created_at, NEW.created_at)
        {_SESSION_UPDATE};
    INSERT INTO admin_llm_session_requests ({_LINK_COLUMNS})
        VALUES (NEW.request_id, NEW.organization_id, NEW.principal_id, NEW.session_id);
"""
_TRIGGER = "admin_request_register_session"


def install(connection):
    """Register each source-backed request in its own transaction, including older writers."""
    if connection.dialect.name == "postgresql":
        # Serializes installation and delta capture with all writers during the backfill.
        connection.exec_driver_sql("LOCK TABLE admin_requests IN SHARE ROW EXCLUSIVE MODE")
        present = connection.scalar(
            text(
                "SELECT 1 FROM pg_trigger WHERE tgrelid = 'admin_requests'::regclass "
                "AND tgname = :trigger AND NOT tgisinternal"
            ),
            {"trigger": _TRIGGER},
        )
    else:
        present = connection.scalar(
            text(
                "SELECT 1 FROM sqlite_master WHERE type='trigger' "
                "AND tbl_name='admin_requests' AND name=:trigger"
            ),
            {"trigger": _TRIGGER},
        )
    if present:
        return
    install_objects(connection.dialect.name, connection.exec_driver_sql)


def install_objects(dialect, execute):
    """Create the revision's trigger and backfill. Also accepts Alembic's offline executor."""
    if dialect == "postgresql":
        execute(f"""
            CREATE FUNCTION {_TRIGGER}() RETURNS trigger AS $body$
            BEGIN {_ON_INSERT} RETURN NEW; END;
            $body$ LANGUAGE plpgsql SET search_path FROM CURRENT
        """)
        execute(f"""
            CREATE TRIGGER {_TRIGGER} AFTER INSERT ON admin_requests
            FOR EACH ROW EXECUTE FUNCTION {_TRIGGER}()
        """)
    else:
        execute(f"""
            CREATE TRIGGER {_TRIGGER} AFTER INSERT ON admin_requests
            FOR EACH ROW BEGIN {_ON_INSERT} END
        """)
    execute(f"""
        INSERT INTO admin_users ({_USER_COLUMNS})
        SELECT DISTINCT {_USER_COLUMNS} FROM admin_requests WHERE TRUE
        ON CONFLICT ({_USER_COLUMNS}) DO NOTHING
    """)
    execute(f"""
        INSERT INTO admin_llm_sessions ({_SESSION_COLUMNS}, first_request_at, last_request_at)
        SELECT {_SESSION_COLUMNS}, min(created_at), max(created_at)
        FROM admin_requests GROUP BY {_SESSION_COLUMNS} {_SESSION_UPDATE}
    """)
    execute(f"""
        INSERT INTO admin_llm_session_requests ({_LINK_COLUMNS})
        SELECT {_LINK_COLUMNS} FROM admin_requests WHERE TRUE ON CONFLICT (request_id) DO NOTHING
    """)


def uninstall(dialect, execute):
    if dialect == "postgresql":
        execute(f"DROP TRIGGER {_TRIGGER} ON admin_requests")
        execute(f"DROP FUNCTION {_TRIGGER}()")
    else:
        execute(f"DROP TRIGGER {_TRIGGER}")
