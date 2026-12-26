"""Settings, read from demobank/.env or DEMOBANK_* environment variables."""
import ipaddress
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

ENV_FILE = Path(__file__).resolve().parent / ".env"


class Settings(BaseSettings):
    HARDENED: bool = False  # true switches every documented weakness off
    FILES_DIR: Path = Path(__file__).resolve().parents[1] / "run" / "demobank-files"  # statements and planted fake files
    BANKSHIELD_EVENTS_URL: str = "http://127.0.0.1:8000/api/v1/events"
    BLOCKLIST: bool = False  # true refuses the addresses that BankShield has blocked (blocklist.py)
    INGEST_TOKEN: str = ""  # copied from backend/.env by scripts/ingest_token.py
    LISTEN_HOST: str = "127.0.0.1"
    LISTEN_PORT: int = 8100
    POSTGRES_SERVER: str = "127.0.0.1"
    POSTGRES_PORT: int = 5440
    POSTGRES_USER: str = "demobank_user"
    POSTGRES_PASSWORD: str = ""
    POSTGRES_DB: str = "demobank"

    model_config = SettingsConfigDict(env_file=ENV_FILE, env_prefix="DEMOBANK_", extra="ignore")

    @field_validator("LISTEN_HOST")
    @classmethod
    def _never_all_interfaces(cls, v):
        """The app is vulnerable on purpose: allow loopback or one private (host-only) address, nothing wider."""
        ip = ipaddress.ip_address("127.0.0.1" if v == "localhost" else v)
        if ip.is_unspecified or not (ip.is_loopback or ip.is_private):
            raise ValueError("must be loopback or the VM's private host-only address, never 0.0.0.0 or a public address")
        return str(ip)

    @field_validator("BANKSHIELD_EVENTS_URL")
    @classmethod
    def _events_stay_local(cls, v):
        url = urlsplit(v)
        ip = ipaddress.ip_address("127.0.0.1" if url.hostname == "localhost" else url.hostname or "")
        if url.scheme not in ("http", "https") or ip.is_unspecified or not (ip.is_loopback or ip.is_private):
            raise ValueError("must be an http(s) URL with a loopback or private address")
        return v

    @field_validator("POSTGRES_DB")
    @classmethod
    def _own_database_only(cls, v):
        if v != "demobank":  # seed --reset drops tables, so it must never point at the BankShield database
            raise ValueError("must be 'demobank'")
        return v

    @property
    def blocklist_url(self):
        """Next to the events, so it is as local as they are and there is only one address to set."""
        return urljoin(self.BANKSHIELD_EVENTS_URL, "ips/blocklist")

    @property
    def database_url(self):
        return URL.create("postgresql+psycopg2", self.POSTGRES_USER, self.POSTGRES_PASSWORD,
                          self.POSTGRES_SERVER, self.POSTGRES_PORT, self.POSTGRES_DB)
