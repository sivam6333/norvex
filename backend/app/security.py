from collections import OrderedDict
from secrets import token_urlsafe
from threading import Lock
from time import monotonic

from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from .config import settings

bearer_scheme = HTTPBearer(auto_error=False)
SESSION_SECONDS = 45 * 60
MAX_SESSIONS = 32
_sessions = OrderedDict()
_lock = Lock()


def _purge(now):
    while _sessions and next(iter(_sessions.values()))[1] <= now:
        _sessions.popitem(last=False)


def create_token(subject: str) -> str:
    token = token_urlsafe(32)
    with _lock:
        now = monotonic()
        _purge(now)
        while len(_sessions) >= MAX_SESSIONS:
            _sessions.popitem(last=False)
        _sessions[token] = (subject, now + SESSION_SECONDS)
    return token


def revoke_token(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)):
    if credentials:
        with _lock:
            _sessions.pop(credentials.credentials, None)
    return {"signed_out": True}


def require_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> str:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, "Bearer token required")
    with _lock:
        _purge(monotonic())
        session = _sessions.get(credentials.credentials)
    if not session or session[0] != settings.admin_username:
        raise HTTPException(401, "Invalid or expired token")
    return session[0]
