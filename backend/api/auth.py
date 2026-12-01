"""
Basic shared-login authentication for the POC.

One demo account, read from the environment (UC3_AUTH_USERNAME and
UC3_AUTH_PASSWORD, normally set in the project's .env). There is no user store,
no roles and no registration: this exists so the demo is not open to anyone who
can reach it, not as a production identity system.

Flow:
    POST /auth/login    checks the credentials and sets a signed session cookie
    GET  /auth/session  says whether the current cookie is valid (and for whom)
    POST /auth/logout   clears the cookie

Every other path, the API docs included, is refused with 401 unless the request
carries a valid session cookie. The cookie is HttpOnly and SameSite=Lax, holds
the username and an expiry, and is signed with HMAC-SHA256 so it cannot be
forged or extended. The signing key is UC3_AUTH_SECRET if set; otherwise a
random key is made at startup, so restarting the server signs everyone out.

Fails closed: if the credentials are not configured, nobody can sign in.
UC3_AUTH_DISABLED=1 turns the check off; it exists for the automated test
suites, which exercise the API directly.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import os
import secrets
import time
from dataclasses import dataclass

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

log = logging.getLogger("uc3.auth")

COOKIE_NAME = "uc3_session"
SESSION_SECONDS = 8 * 60 * 60
FAILED_LOGIN_DELAY_SECONDS = 0.5
PUBLIC_PATHS = {"/auth/login", "/auth/logout", "/auth/session"}


@dataclass(frozen=True)
class AuthConfig:
    enabled: bool
    username: str | None
    password: str | None
    secret: bytes

    @property
    def configured(self) -> bool:
        return bool(self.username) and bool(self.password)

    @classmethod
    def from_env(cls, env: dict | None = None) -> "AuthConfig":
        env = os.environ if env is None else env
        disabled = (env.get("UC3_AUTH_DISABLED") or "").strip().lower() in ("1", "true", "yes", "on")
        secret = (env.get("UC3_AUTH_SECRET") or "").encode() or secrets.token_bytes(32)
        return cls(
            enabled=not disabled,
            username=(env.get("UC3_AUTH_USERNAME") or "").strip() or None,
            password=env.get("UC3_AUTH_PASSWORD") or None,
            secret=secret,
        )


def _sign(secret: bytes, payload: str) -> str:
    return base64.urlsafe_b64encode(hmac.new(secret, payload.encode(), hashlib.sha256).digest()).decode().rstrip("=")


def make_token(config: AuthConfig, username: str, now: float | None = None) -> str:
    expires = int((now or time.time()) + SESSION_SECONDS)
    payload = base64.urlsafe_b64encode(f"{username}|{expires}".encode()).decode().rstrip("=")
    return f"{payload}.{_sign(config.secret, payload)}"


def read_token(config: AuthConfig, token: str | None, now: float | None = None) -> str | None:
    """The username in a valid, unexpired token, else None."""
    if not token or "." not in token:
        return None
    payload, signature = token.rsplit(".", 1)
    if not hmac.compare_digest(signature, _sign(config.secret, payload)):
        return None
    try:
        username, expires = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode().rsplit("|", 1)
        if int(expires) < (now or time.time()):
            return None
    except (ValueError, UnicodeDecodeError):
        return None
    return username if username == config.username else None


def _config(request: Request) -> AuthConfig:
    return request.app.state.auth


async def require_session(request: Request, call_next):
    """HTTP middleware: refuse every non-auth path without a valid session."""
    config: AuthConfig | None = getattr(request.app.state, "auth", None)
    if config is None or not config.enabled or request.url.path in PUBLIC_PATHS or request.method == "OPTIONS":
        return await call_next(request)
    if read_token(config, request.cookies.get(COOKIE_NAME)) is None:
        return JSONResponse(status_code=401, content={"detail": "Sign in to continue."})
    return await call_next(request)


router = APIRouter(prefix="/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(max_length=200)
    password: str = Field(max_length=200)


class SessionOut(BaseModel):
    authenticated: bool
    username: str | None = None


@router.post("/login", response_model=SessionOut)
async def login(body: LoginIn, request: Request, response: Response) -> SessionOut:
    config = _config(request)
    if not config.enabled:
        return SessionOut(authenticated=True, username=None)
    if not config.configured:
        log.warning("login refused: UC3_AUTH_USERNAME / UC3_AUTH_PASSWORD are not configured")
        raise HTTPException(status_code=503, detail="Sign-in is not configured on this server.")
    user_ok = hmac.compare_digest(body.username.strip().lower().encode(), config.username.lower().encode())
    pass_ok = hmac.compare_digest(body.password.encode(), config.password.encode())
    if not (user_ok and pass_ok):
        await asyncio.sleep(FAILED_LOGIN_DELAY_SECONDS)  # slows repeated guessing
        raise HTTPException(status_code=401, detail="Incorrect username or password.")
    response.set_cookie(COOKIE_NAME, make_token(config, config.username), max_age=SESSION_SECONDS,
                        httponly=True, samesite="lax", secure=request.url.scheme == "https", path="/")
    return SessionOut(authenticated=True, username=config.username)


@router.get("/session", response_model=SessionOut)
def session(request: Request) -> SessionOut:
    config = _config(request)
    if not config.enabled:
        return SessionOut(authenticated=True, username=None)
    username = read_token(config, request.cookies.get(COOKIE_NAME))
    if username is None:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    return SessionOut(authenticated=True, username=username)


@router.post("/logout", status_code=204)
def logout(response: Response) -> Response:
    response.delete_cookie(COOKIE_NAME, path="/")
    response.status_code = 204
    return response
