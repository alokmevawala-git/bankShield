"""Database schema versions (Alembic). seed.py calls upgrade_database(); the API refuses to start on an old schema."""
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

BACKEND = Path(__file__).resolve().parents[2]


def _config(engine) -> Config:
    config = Config(str(BACKEND / "alembic.ini"))
    config.attributes["engine"] = engine
    return config


def upgrade_database(engine) -> None:
    """Create or upgrade the schema. Databases made before Alembic was used are first marked as version 0001."""
    tables = inspect(engine).get_table_names()
    if "security_events" in tables and "alembic_version" not in tables:
        command.stamp(_config(engine), "0001")
    command.upgrade(_config(engine), "head")


def require_current(engine) -> None:
    with engine.connect() as connection:
        current = MigrationContext.configure(connection).get_current_revision()
    head = ScriptDirectory.from_config(_config(engine)).get_current_head()
    if current != head:
        raise RuntimeError(f"The database schema is at version {current}, the code needs {head}. Run seed.py in backend/ to upgrade it.")
