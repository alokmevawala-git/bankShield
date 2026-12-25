from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List

class Settings(BaseSettings):
    PROJECT_NAME: str = "BankShield Security Platform"
    API_V1_STR: str = "/api/v1"
    SECRET_KEY: str = "supersecret_bankshield_dev_key_replace_in_production_1234567890"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 8  # 8 hours
    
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

    @property
    def SQLALCHEMY_DATABASE_URI(self) -> str:
        return f"postgresql+psycopg2://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}@{self.POSTGRES_SERVER}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"

    model_config = SettingsConfigDict(env_file=".env", extra="allow", case_sensitive=True)

settings = Settings()
