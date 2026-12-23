import base64
from typing import Literal
from pydantic import computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    ENV:Literal["development", "production"] = "development"
    PROJECT_NAME: str = "authservice"
    BASE_URL: str = "http://localhost:8000"

    DB_USER: str = "postgres"
    DB_PASSWORD: str | None = None
    DB_HOST: str = "db"
    DB_PORT: int = 5432
    DB_NAME: str = "auth_db"
    DB_URL: str | None = None
    REDIS_URL: str = "redis://localhost:6379/0"

    @computed_field
    @property
    def DATABASE_URL(self) -> str:
        if self.DB_URL:
            return self.DB_URL
        return f"postgresql+asyncpg://{self.DB_USER}:{self.DB_PASSWORD}@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"

    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS : int = 30
    JWT_ISSUER: str = "auth-service"
    JWT_AUDIENCE: str = "auth-service"
    JWT_KEY_ID: str = "default"
    JWT_PRIVATE_KEY_B64: str
    JWT_PUBLIC_KEY_B64: str
    @computed_field
    @property
    def JWT_PRIVATE_KEY(self) -> str:
        return base64.b64decode(self.JWT_PRIVATE_KEY_B64).decode("utf-8")

    @computed_field
    @property
    def JWT_PUBLIC_KEY(self) -> str:
        return base64.b64decode(self.JWT_PUBLIC_KEY_B64).decode("utf-8")

    SENDGRID_API_KEY: str
    SENDGRID_FROM_EMAIL: str

    model_config = SettingsConfigDict(
        env_file= ".env",
        env_file_encoding = "utf-8",
        extra="ignore"
    )

settings = Settings()
# print(settings)