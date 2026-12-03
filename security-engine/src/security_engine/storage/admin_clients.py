"""Keep the latest authenticated heartbeat for each locally linked component."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, String, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Mapped, mapped_column

from security_engine.storage.admin_db import AdminBase

HEARTBEAT_INTERVAL = 60
STALE_AFTER = 150
OFFLINE_AFTER = 300


class ClientHeartbeat(AdminBase):
    __tablename__ = "admin_client_heartbeats"

    organization_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    kind: Mapped[str] = mapped_column(String(12), primary_key=True)
    client_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    version: Mapped[str | None] = mapped_column(String(40))
    protection: Mapped[str | None] = mapped_column(String(8))


def record_heartbeat(store, organization_id, kind, client_id, *, version=None, protection=None):
    insert = pg_insert if store.engine.dialect.name == "postgresql" else sqlite_insert
    incoming = insert(ClientHeartbeat).values(
        organization_id=organization_id,
        kind=kind,
        client_id=client_id,
        last_seen_at=datetime.now(UTC),
        version=version,
        protection=protection,
    )
    newest = incoming.excluded
    with store.sessions.begin() as session:
        session.execute(
            incoming.on_conflict_do_update(
                index_elements=[
                    ClientHeartbeat.organization_id,
                    ClientHeartbeat.kind,
                    ClientHeartbeat.client_id,
                ],
                set_={
                    "last_seen_at": newest.last_seen_at,
                    "version": newest.version,
                    "protection": newest.protection,
                },
                where=ClientHeartbeat.last_seen_at <= newest.last_seen_at,
            )
        )


def list_clients(store, organization_id: str, *, now: datetime | None = None):
    now = now or datetime.now(UTC)
    items = []
    with store.sessions() as session:
        for row in session.scalars(
            select(ClientHeartbeat)
            .where(ClientHeartbeat.organization_id == organization_id)
            .order_by(ClientHeartbeat.kind, ClientHeartbeat.client_id)
        ):
            # SQLite returns UTC timestamps without an offset.
            seen = row.last_seen_at
            if seen.tzinfo is None:
                seen = seen.replace(tzinfo=UTC)
            age = (now - seen).total_seconds()
            state = (
                "offline" if age >= OFFLINE_AFTER else "stale" if age >= STALE_AFTER else "online"
            )
            items.append(
                dict(
                    kind=row.kind,
                    client_id=row.client_id,
                    status=state,
                    last_seen_at=seen,
                    version=row.version,
                    protection=row.protection,
                )
            )
    known = {item["kind"] for item in items}
    for kind in ("extension", "proxy"):
        if kind not in known:
            items.append(
                dict(
                    kind=kind,
                    client_id=None,
                    status="unknown",
                    last_seen_at=None,
                    version=None,
                    protection=None,
                )
            )
    return dict(
        items=items,
        heartbeat_interval_seconds=HEARTBEAT_INTERVAL,
        stale_after_seconds=STALE_AFTER,
        offline_after_seconds=OFFLINE_AFTER,
    )
