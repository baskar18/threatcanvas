from pydantic_settings import BaseSettings
from typing import Optional
import secrets

class Settings(BaseSettings):
    APP_NAME: str = "ThreatCanvas"
    VERSION: str = "1.0.0"
    DEBUG: bool = False
    SECRET_KEY: str = secrets.token_urlsafe(32)

    DATABASE_URL: str = "sqlite:///./threatcanvas.db"
    POSTGRES_URL: Optional[str] = None

    # AI is optional. ThreatCanvas runs fully on the deterministic rules engine
    # when AI_ENABLED is false or no provider key is configured. The per-model
    # "use_ai" preference can only turn AI on when it is actually available.
    AI_ENABLED: bool = True
    AI_PROVIDER: str = "openai"
    OPENAI_API_KEY: Optional[str] = None
    ANTHROPIC_API_KEY: Optional[str] = None
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3"

    AUTH_ENABLED: bool = False
    AUTH_MODE: str = "single"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7

    GITHUB_CLIENT_ID: Optional[str] = None
    GITHUB_CLIENT_SECRET: Optional[str] = None

    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://localhost:5173"]

    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
