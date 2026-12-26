from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from app.audit.digest import digest_file_from_settings
from app.core.config import settings

engine = create_engine(
    settings.SQLALCHEMY_DATABASE_URI,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    execution_options={"audit_digests": digest_file_from_settings()}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

