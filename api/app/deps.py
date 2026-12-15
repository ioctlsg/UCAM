"""Authentication principals: interactive users (JWT) and API tokens (ucam_*).

Both produce a Principal dict; `require_scope` enforces token scopes so a
future agent can only ever do what its token allows — never more.
"""

import hashlib
import logging

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .db import execute, query
from .security import decode_token

bearer = HTTPBearer(auto_error=False)

ALL_SCOPES = ("read", "scan", "syslog_apply")


def audit(actor: str, action: str, target: str | None = None, detail: str | None = None) -> None:
    """Append to the audit ledger. Never pass secrets into detail."""
    execute(
        "INSERT INTO action_audit (actor, action, target, detail) VALUES (%s, %s, %s, %s)",
        (actor, action, target, (detail or "")[:500] or None),
    )


def get_principal(credentials: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = credentials.credentials
    if token.startswith("ucam_"):
        row = query(
            "SELECT id, name, scopes FROM api_tokens WHERE token_hash = %s",
            (hashlib.sha256(token.encode()).hexdigest(),),
            one=True,
        )
        if not row:
            raise HTTPException(status_code=401, detail="Unknown token")
        execute("UPDATE api_tokens SET last_used_at = now() WHERE id = %s", (row["id"],))
        return {"type": "token", "actor": f"token:{row['name']}", "name": row["name"], "scopes": row["scopes"]}
    try:
        payload = decode_token(token)
    except Exception as e:
        logging.getLogger("ucam.auth").warning("token decode failed: %s: %s", type(e).__name__, e)
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = query("SELECT id, username FROM users WHERE id = %s", (payload["sub"],), one=True)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    # humans carry every scope
    return {"type": "user", "actor": user["username"], "id": user["id"], "name": user["username"], "scopes": list(ALL_SCOPES)}


def current_user(principal: dict = Depends(get_principal)) -> dict:
    """Backwards-compatible alias used by existing routers: human users only."""
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="Interactive login required")
    return {"id": principal["id"], "username": principal["name"]}


def require_scope(scope: str):
    def checker(principal: dict = Depends(get_principal)) -> dict:
        if scope not in principal["scopes"]:
            raise HTTPException(status_code=403, detail=f"Token lacks scope '{scope}'")
        return principal

    return checker
