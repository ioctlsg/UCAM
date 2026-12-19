import os


class Settings:
    DATABASE_URL: str = os.environ.get(
        "DATABASE_URL", "postgresql://ucam:change-me-strong-password@localhost:5432/ucam"
    )
    SCAN_TIMING: str = os.environ.get("SCAN_TIMING", "4")
    # Fallback breadth if a job carries no depth; jobs choose per-scan via scan_jobs.depth
    SCAN_PORTS: str = os.environ.get("SCAN_PORTS", "top-1000")
    PING_TIMEOUT_SECONDS: int = int(os.environ.get("PING_TIMEOUT_SECONDS", "600"))
    VERSION_TIMEOUT_SECONDS: int = int(os.environ.get("VERSION_TIMEOUT_SECONDS", "1200"))
    VERSION_BATCH_SIZE: int = int(os.environ.get("VERSION_BATCH_SIZE", "25"))
    SCAN_OS: bool = os.environ.get("SCAN_OS", "true").lower() in ("1", "true", "yes")
    # Accuracy gate for osmatch entries nmap reports (it emits low-confidence guesses too).
    # 90+, not 70: partial probe sets (single-open-port devices, routed paths where a
    # firewall answers our OS probes) routinely top out with a WRONG ~80% "Windows"
    # match; anything below 90% is a coin flip and does not belong in the inventory.
    OS_MIN_ACCURACY: int = int(os.environ.get("OS_MIN_ACCURACY", "90"))
    # Fernet key that decrypts the camera credential vault (same secret as the API)
    VAULT_KEY: str = os.environ.get("VAULT_KEY", "")


settings = Settings()
