from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..db import query
from ..security import create_token, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest):
    user = query(
        "SELECT id, username, password_hash FROM users WHERE username = %s",
        (body.username,),
        one=True,
    )
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return TokenResponse(access_token=create_token(user["id"], user["username"]), username=user["username"])
