"""Authentication and authorization for the API (brief sections 27 and 48).

No custom login system. The user is authenticated by Google:

* AUTH_MODE=iap   : the dashboard runs behind Identity-Aware Proxy, which signs a JWT in
                    the `x-goog-iap-jwt-assertion` header. The API verifies its signature,
                    issuer and audience, then maps the `email` claim to a role from
                    config/access.yaml. The dashboard forwards the header to the API.
* AUTH_MODE=local : developer mode on a laptop. Every request is the configured
                    LOCAL_USER_EMAIL. Refused when running on Cloud Run (K_SERVICE is set),
                    so it can never be enabled in a deployment by mistake.

Roles: admin (read + change state), viewer (read-only). Unlisted users get 403.
"""

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

import yaml
from fastapi import Depends, Header, HTTPException

from api.ratelimit import RateLimiter
from common.config import get_settings

IAP_ISSUER = "https://cloud.google.com/iap"
IAP_CERTS_URL = "https://www.gstatic.com/iap/verify/public_key"

Role = Literal["admin", "viewer"]


@dataclass(frozen=True)
class User:
    email: str
    role: Role

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


@lru_cache
def load_access(config_dir: str) -> dict[str, Role]:
    data = yaml.safe_load((Path(config_dir) / "access.yaml").read_text(encoding="utf-8")) or {}
    roles: dict[str, Role] = {e.lower(): "viewer" for e in data.get("viewers") or []}
    roles.update({e.lower(): "admin" for e in data.get("admins") or []})
    return roles


def role_for(email: str, roles: dict[str, Role]) -> User:
    role = roles.get(email.lower())
    if role is None:
        raise HTTPException(status_code=403, detail="not authorized for this application")
    return User(email=email.lower(), role=role)


def verify_iap_jwt(token: str, audience: str) -> str:
    """Return the verified email from an IAP JWT, or raise 401."""
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token

    try:
        claims = id_token.verify_token(
            token, google_requests.Request(), audience=audience, certs_url=IAP_CERTS_URL
        )
    except Exception:  # noqa: BLE001 - any verification failure is an authentication failure
        raise HTTPException(status_code=401, detail="invalid identity token") from None
    if claims.get("iss") != IAP_ISSUER or not claims.get("email"):
        raise HTTPException(status_code=401, detail="invalid identity token")
    return claims["email"]


@lru_cache
def read_limiter(limit: int) -> RateLimiter:
    return RateLimiter(limit)


@lru_cache
def write_limiter(limit: int) -> RateLimiter:
    return RateLimiter(limit)


def authenticate(x_goog_iap_jwt_assertion: str | None) -> User:
    settings = get_settings()
    roles = load_access(settings.config_dir)
    if settings.auth_mode == "local":
        if os.environ.get("K_SERVICE"):
            raise HTTPException(status_code=500, detail="local auth mode is not allowed here")
        return role_for(settings.local_user_email, roles)
    if not x_goog_iap_jwt_assertion:
        raise HTTPException(status_code=401, detail="authentication required")
    email = verify_iap_jwt(x_goog_iap_jwt_assertion, settings.iap_audience)
    return role_for(email, roles)


def current_user(
    x_goog_iap_jwt_assertion: Annotated[str | None, Header()] = None,
) -> User:
    """Authenticated user with a role; counts the request against the user's read limit."""
    user = authenticate(x_goog_iap_jwt_assertion)
    read_limiter(get_settings().api_rate_limit_per_minute).check(user.email)
    return user


def require_admin(user: Annotated[User, Depends(current_user)]) -> User:
    """Admin role required; state changes also count against the (smaller) write limit."""
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="admin role required")
    write_limiter(get_settings().api_write_rate_limit_per_minute).check(user.email)
    return user
