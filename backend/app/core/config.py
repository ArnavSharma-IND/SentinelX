from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_NAME: str = "SentinelX"
    APP_ENV: str = "development"
    APP_VERSION: str = "0.1.0"
    SECRET_KEY: str = "dev-only-insecure-secret-key-replace-in-production-64chars"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ALLOWED_ORIGINS: str = "http://localhost,http://localhost:5173,http://localhost:80"

    DATABASE_URL: str = "sqlite:///./sentinelx_local.db"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    STORAGE_DIR: str = "./data/uploads"
    MODEL_DIR: str = "./data/models"
    FAISS_DIR: str = "./data/faiss"
    ARTIFACT_DIR: str = "./data/artifacts"
    INTEGRITY_ANCHOR_PATH: str = "./data/integrity_anchors.jsonl"
    SENTINELX_INTEGRITY_HMAC_KEY: str = "dev-only-sentinelx-integrity-hmac-key-replace-in-prod"
    MAX_UPLOAD_MB: int = 50

    LLM_PROVIDER: str = "offline"  # offline | gemini | openai_compatible
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    OPENAI_COMPATIBLE_BASE_URL: str = ""
    OPENAI_COMPATIBLE_API_KEY: str = ""
    OPENAI_COMPATIBLE_MODEL: str = ""

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    def ensure_dirs(self) -> None:
        for d in (self.STORAGE_DIR, self.MODEL_DIR, self.FAISS_DIR, self.ARTIFACT_DIR):
            Path(d).mkdir(parents=True, exist_ok=True)
        Path(self.INTEGRITY_ANCHOR_PATH).parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.ensure_dirs()
    return s


settings = get_settings()
