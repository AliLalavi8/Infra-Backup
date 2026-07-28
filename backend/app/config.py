from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str
    redis_url: str
    secret_key: str
    encryption_key: str
    admin_username: str = "admin"
    admin_password: str = "changeme123"
    access_token_expire_minutes: int = 60
    retention_days: int = 30

    class Config:
        env_file = ".env"


settings = Settings()
