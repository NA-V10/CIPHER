"""Shared Alembic env logic for the main and vault databases."""
from __future__ import annotations

from alembic import context
from sqlalchemy import MetaData

from cipher.config import Settings
from cipher.storage.db import make_engine


def run(metadata: MetaData, which: str) -> None:
    settings = Settings.from_env()
    url = settings.database_url if which == "main" else settings.vault_database_url
    url = context.get_x_argument(as_dictionary=True).get("url", url)
    if context.is_offline_mode():
        context.configure(url=url, target_metadata=metadata, literal_binds=True,
                          render_as_batch=url.startswith("sqlite"))
        with context.begin_transaction():
            context.run_migrations()
        return
    engine = make_engine(url)
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=metadata,
                          render_as_batch=url.startswith("sqlite"), compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()
