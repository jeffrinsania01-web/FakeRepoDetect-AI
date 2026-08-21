from pathlib import Path

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    GITHUB_TOKEN: str = ""
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "gpt-4o"
    LLM_BASE_URL: str = "https://api.openai.com/v1"
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000
    DEBUG: bool = False
    DATABASE_URL: str = "sqlite+aiosqlite:///./fakerepodetect.db"
    DATABASE_POOL_SIZE: int = 5
    DATABASE_MAX_OVERFLOW: int = 10
    DATABASE_POOL_TIMEOUT: int = 30
    REDIS_URL: str = "redis://localhost:6379/0"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "test"
    CORS_ORIGINS: list[str] = ["http://localhost:5173"]
    MAX_REPO_SIZE_MB: int = 50
    MAX_FILE_SIZE_KB: int = 500
    MAX_CLONE_DEPTH: int = 1
    ANALYSIS_TIMEOUT_SECONDS: int = 120
    RISK_WEIGHTS: dict = {
        "secrets": 0.20,
        "obfuscation": 0.15,
        "network_behavior": 0.20,
        "dependencies": 0.15,
        "suspicious_patterns": 0.15,
        "static_analysis": 0.10,
        "llm_analysis": 0.05,
    }
    RISK_THRESHOLDS: dict = {
        "low": 0.3,
        "medium": 0.5,
        "high": 0.7,
        "critical": 0.9,
    }

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
