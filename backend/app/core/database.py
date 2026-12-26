from sqlalchemy import create_engine
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError, TimeoutError
from sqlalchemy.orm import declarative_base, sessionmaker
from app.audit.digest import digest_file_from_settings
from app.core.config import settings

engine = create_engine(
    settings.SQLALCHEMY_DATABASE_URI,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    connect_args={"connect_timeout": 3},  # seconds; without it a server that does not answer blocks every request
    execution_options={"audit_digests": digest_file_from_settings()}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def is_database_down(error: BaseException) -> bool:
    """The database cannot be used now, so trying again later can help. False for errors that the data itself causes:
    those would come back every time."""
    if isinstance(error, TimeoutError):  # no free connection
        return True
    if not isinstance(error, DBAPIError):
        return False
    if error.connection_invalidated:
        return True
    code = getattr(error.orig, "pgcode", None)
    # 08: connection, 53: out of connections, memory or disk space, 57P: shutting down or starting.
    # No code: the server was never reached, or it went away.
    return isinstance(error, (OperationalError, InterfaceError)) and (code is None or code.startswith(("08", "53", "57P")))

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

