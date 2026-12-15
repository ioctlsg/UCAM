"""Scoped API tokens for automation and future agents."""

import hashlib
import secrets

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..db import execute, query
from ..deps import ALL_SCOPES, audit, get_principal

router = APIRouter(prefix="/tokens", tags=["tokens"])


class TokenBody(BaseModel):
    name: str
    scopes: list[str] = ["read"]


@router.post("")
def create_token(body: TokenBody, principal: dict = Depends(get_principal)):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="Only interactive logins can mint tokens")
    bad = [s for s in body.scopes if s not in ALL_SCOPES]
    if bad:
        raise HTTPException(status_code=422, detail=f"Unknown scopes: {bad}. Valid: {list(ALL_SCOPES)}")
    if not body.name.strip():
        raise HTTPException(status_code=422, detail="Token name is required")
    plaintext = "ucam_" + secrets.token_hex(24)
    try:
        tid = execute(
            "INSERT INTO api_tokens (name, token_hash, scopes) VALUES (%s, %s, %s) RETURNING id",
            (body.name.strip(), hashlib.sha256(plaintext.encode()).hexdigest(), body.scopes),
            returning="id",
        )
    except Exception:
        raise HTTPException(status_code=409, detail=f"Token name '{body.name}' already exists")
    audit(principal["actor"], "token.create", body.name, ",".join(body.scopes))
    # The plaintext is shown exactly once; only its SHA-256 is stored.
    return {"id": tid, "name": body.name, "scopes": body.scopes, "token": plaintext}


@router.get("")
def list_tokens(principal: dict = Depends(get_principal)):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="Only interactive logins can list tokens")
    return query(
        "SELECT id, name, scopes, created_at, last_used_at FROM api_tokens ORDER BY id",
    )


@router.delete("/{token_id}")
def revoke_token(token_id: int, principal: dict = Depends(get_principal)):
    if principal["type"] != "user":
        raise HTTPException(status_code=403, detail="Only interactive logins can revoke tokens")
    row = query("SELECT name FROM api_tokens WHERE id = %s", (token_id,), one=True)
    if not row:
        raise HTTPException(status_code=404, detail="Token not found")
    execute("DELETE FROM api_tokens WHERE id = %s", (token_id,))
    audit(principal["actor"], "token.revoke", row["name"])
    return {"revoked": True}
