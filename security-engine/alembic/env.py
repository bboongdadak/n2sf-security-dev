"""Apply administrative audit migrations using N2SF_ADMIN_DATABASE_URL."""

import os

from alembic import context

from security_engine.storage.admin_db import admin_metadata, create_admin_engine

config = context.config
url = os.getenv("N2SF_ADMIN_DATABASE_URL") or os.getenv("ADMIN_DATABASE_URL")
if not url:
    raise RuntimeError("Set N2SF_ADMIN_DATABASE_URL before running migrations.")
target_metadata = admin_metadata()

if context.is_offline_mode():
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_admin_engine(url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()
