"""Vault lookups for camera tasks: resolve and decrypt ONE camera's account.

The task args carry inline credentials (agents/tokens) or empty strings.
Empty means "vault": one row per camera IP is decrypted here, at pickup,
so no vault password ever travels through the Redis queue. A camera with
no row is a visible NoCredentials outcome, decided by the caller.
"""

import logging

from cryptography.fernet import Fernet, InvalidToken

from .config import settings
from .db import query

log = logging.getLogger("ucam.worker")

_fernet: Fernet | None = None


def _key() -> Fernet | None:
    global _fernet
    if not settings.VAULT_KEY:
        return None
    if _fernet is None:
        _fernet = Fernet(settings.VAULT_KEY.encode())
    return _fernet


def lookup(ip: str) -> tuple[str, str] | None:
    """Return (username, password) saved for this camera, or None if unsaved.

    Raises RuntimeError when a row exists but cannot be decrypted, which
    means the VAULT_KEY changed under us — a loud misconfiguration, not a
    per-camera problem.
    """
    row = query(
        "SELECT username, password_encrypted FROM camera_credentials WHERE ip = %s::inet",
        (ip,), one=True,
    )
    if row is None:
        return None
    f = _key()
    if f is None:
        raise RuntimeError("camera credentials are saved but VAULT_KEY is not configured on the worker")
    try:
        return row["username"], f.decrypt(row["password_encrypted"].encode()).decode()
    except InvalidToken as exc:
        log.error("vault entry for %s unreadable: VAULT_KEY mismatch?", ip)
        raise RuntimeError("vault entry could not be decrypted (VAULT_KEY mismatch?)") from exc


def resolve(ip: str, inline_user: str, inline_pass: str) -> tuple[str, str] | None:
    """Credentials for one target: inline pair wins, otherwise the vault row."""
    if inline_user:
        return inline_user, inline_pass or ""
    return lookup(ip)
