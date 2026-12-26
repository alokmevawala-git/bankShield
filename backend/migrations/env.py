"""Alembic environment. Uses the application's own database settings, so there is no second place for credentials."""
import sys
from pathlib import Path

from alembic import context

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app.models  # noqa: E402,F401  registers all tables
from app.core.database import Base, engine as app_engine  # noqa: E402

engine = context.config.attributes.get("engine") or app_engine  # tests and tools can pass their own

with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()
