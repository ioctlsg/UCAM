import os


class Settings:
    DATABASE_URL: str = os.environ.get(
        "DATABASE_URL", "postgresql://ucam:change-me-strong-password@localhost:5432/ucam"
    )
    REDIS_URL: str = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
    SECRET_KEY: str = os.environ.get("SECRET_KEY", "insecure-dev-key")
    # Fernet key (base64, 44 chars) that encrypts the camera credential vault.
    # Without it the vault is disabled: credentials stay run-only, as before.
    VAULT_KEY: str = os.environ.get("VAULT_KEY", "")
    JWT_TTL_HOURS: int = int(os.environ.get("JWT_TTL_HOURS", "12"))
    ADMIN_USERNAME: str = os.environ.get("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD: str = os.environ.get("ADMIN_PASSWORD", "admin")
    # Celery task routing
    SCAN_TASK_NAME: str = "app.tasks.scan_subnet"
    SYSLOG_TEST_TASK_NAME: str = "app.tasks.syslog_test"
    HIK_RUN_TASK_NAME: str = "app.tasks.hik_run"
    HIK_ENRICH_TASK_NAME: str = "app.tasks.hik_enrich"
    NTP_TEST_TASK_NAME: str = "app.tasks.ntp_test"
    NTP_RUN_TASK_NAME: str = "app.tasks.ntp_run"
    # A syslog verification older than this re-locks the gate
    SYSLOG_VERIFY_TTL_HOURS: int = int(os.environ.get("SYSLOG_VERIFY_TTL_HOURS", "168"))
    # An NTP readiness test older than this re-locks the subnet's gate
    NTP_VERIFY_TTL_HOURS: int = int(os.environ.get("NTP_VERIFY_TTL_HOURS", "168"))


settings = Settings()
