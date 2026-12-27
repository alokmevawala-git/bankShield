import re

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List

# In the repository since the first version, so everyone knows it.
PUBLIC_KEY = "supersecret_bankshield_dev_key_replace_in_production_1234567890"

def is_weak_key(key: str) -> bool:
    return len(key) < 32 or key == PUBLIC_KEY

class Settings(BaseSettings):
    PROJECT_NAME: str = "BankShield Security Platform"
    API_V1_STR: str = "/api/v1"
    # Signs logins and encrypts the secrets of the authenticator apps (scripts/mfa.py key creates it). The server does not start without it.
    SECRET_KEY: str = ""
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15  # then the browser gets a new one with its refresh token
    
    # Service token for POST /api/v1/events (scripts/ingest_token.py creates it). Empty: every event is refused.
    INGEST_TOKEN: str = ""

    # Events per second that one sender may send on average, and how many at once. 0: no limit (for a load test).
    INGEST_RATE_PER_SECOND: float = Field(100, ge=0)
    INGEST_BURST: int = Field(200, ge=1)
    # Largest request body, for every endpoint. The rules need about 0.1 s for an event of this size.
    MAX_BODY_BYTES: int = Field(64 * 1024, ge=1024)

    # Off: every serious alert opens its own incident, as before P4.
    CORRELATION_ENABLED: bool = True
    # Rules that group alerts into incidents: 1 as evaluated in P8, 2 with the additions for banking (improvement/CORRELATION_DESIGN.md).
    CORRELATION_VERSION: int = Field(1, ge=1, le=2)
    # For alerts of network tools: the machine that an event names ("host" in its metadata) links alerts too, and collects risk. The bank does not need it.
    CORRELATION_MACHINES: bool = False
    # Addresses that never link alerts, such as your own proxies or NAT gateways.
    CORRELATION_IGNORED_IPS: List[str] = []
    # Addresses or networks that are never blocked, by the system or by hand: your own servers, proxies and offices.
    QUARANTINE_ALLOW_LIST: List[str] = ["127.0.0.1", "::1"]

    # Proxies (addresses or networks) whose X-Forwarded-For header is believed. Anyone else could write any address in it.
    # Uvicorn reads the header too, for connections from FORWARDED_ALLOW_IPS (default 127.0.0.1): set both the same.
    TRUSTED_PROXIES: List[str] = ["127.0.0.1", "::1"]

    # Signs the audit log (scripts/audit_log.py key creates it). Empty: rows are chained but not signed.
    AUDIT_SIGNING_KEY: str = ""
    # Where the signatures go. Empty: audit-digests/<server>-<port>-<database>.jsonl. Best on another machine or drive.
    AUDIT_DIGEST_FILE: str = ""
    # Minutes between two automatic checks of the audit log. 0: no automatic check.
    AUDIT_CHECK_MINUTES: float = Field(10, ge=0)

    POSTGRES_SERVER: str = "localhost"
    POSTGRES_USER: str = "bankshield_user"
    POSTGRES_PASSWORD: str = "BankShieldSecurePass123!"
    POSTGRES_DB: str = "bankshield"
    POSTGRES_PORT: str = "5432"
    
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://localhost:8000"
    ]

    @field_validator("INGEST_TOKEN")
    @classmethod
    def _long_enough_or_empty(cls, v: str) -> str:
        if v and len(v) < 32:
            raise ValueError("must have at least 32 characters; create one with scripts/ingest_token.py")
        return v

    @field_validator("AUDIT_SIGNING_KEY")
    @classmethod
    def _key_or_empty(cls, v: str) -> str:
        if v and not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError("must be 64 hexadecimal characters; create one with scripts/audit_log.py key")
        return v

    @property
    def SQLALCHEMY_DATABASE_URI(self) -> str:
        # On Windows each connection to "localhost" can lose 2 seconds: IPv6 is tried first, and nothing listens there.
        server = "127.0.0.1" if self.POSTGRES_SERVER == "localhost" else self.POSTGRES_SERVER
        return f"postgresql+psycopg2://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}@{server}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"

    model_config = SettingsConfigDict(env_file=".env", extra="allow", case_sensitive=True)

settings = Settings()
