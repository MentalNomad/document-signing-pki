from __future__ import annotations

import hmac
import secrets
import time
from collections import defaultdict, deque
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import HTTPException, Request

from app.config import Settings

SESSION_MAX_AGE = 30 * 60
PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


class LoginLimiter:
    def __init__(self, attempts: int = 5, window_seconds: int = 300):
        self.attempts = attempts
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, address: str) -> bool:
        now = time.monotonic()
        events = self._events[address]
        while events and events[0] < now - self.window_seconds:
            events.popleft()
        if len(events) >= self.attempts:
            return False
        events.append(now)
        return True

    def clear(self, address: str) -> None:
        self._events.pop(address, None)


def hash_admin_password(password: str) -> str:
    if len(password) < 14:
        raise ValueError("administrator password must be at least 14 characters")
    return PASSWORD_HASHER.hash(password)


def verify_admin_password(encoded_hash: str, password: str) -> bool:
    try:
        return PASSWORD_HASHER.verify(encoded_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def authenticated(request: Request, settings: Settings) -> bool:
    if settings.is_loopback and not settings.authentication_enabled:
        return True
    return bool(request.session.get("authenticated"))


def require_admin(request: Request, settings: Settings) -> None:
    if not authenticated(request, settings):
        raise HTTPException(status_code=401, detail="administrator authentication required")


def csrf_token(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def verify_csrf(request: Request, form: Any) -> None:
    expected = request.session.get("csrf_token") or ""
    supplied = str(form.get("csrf_token", ""))
    if not expected or not hmac.compare_digest(expected, supplied):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


def require_loopback_request(request: Request) -> None:
    host = request.client.host if request.client else ""
    if host not in {"127.0.0.1", "::1", "localhost", "testclient"}:
        raise HTTPException(status_code=403, detail="this operation is restricted to loopback")


def require_loopback_or_test_mode(request: Request, settings: Settings) -> None:
    if settings.test_mode:
        return
    require_loopback_request(request)
