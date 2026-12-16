"""Fernet encryption for the camera credential vault.

A plaintext camera password only exists momentarily, here: the API encrypts
when a human saves, the worker decrypts when a task picks up a camera.
Postgres, the Redis queue, the audit ledger and every API response only ever
see ciphertext (or nothing at all). VAULT_KEY is a Fernet key
(`python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"`);
without it the vault stays disabled and runs keep the old run-only behaviour.
"""

from cryptography.fernet import Fernet, InvalidToken

from .config import settings


def vault_enabled() -> bool:
    return bool(settings.VAULT_KEY)


def _fernet() -> Fernet:
    if not settings.VAULT_KEY:
        raise RuntimeError("VAULT_KEY is not configured: the credential vault is disabled")
    return Fernet(settings.VAULT_KEY.encode())


def encrypt_password(password: str) -> str:
    return _fernet().encrypt(password.encode()).decode()


def decrypt_password(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        # never leak ciphertext details; the fix is environmental, not per-row
        raise RuntimeError("vault entry could not be decrypted (VAULT_KEY mismatch?)") from exc
