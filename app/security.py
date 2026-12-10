import hmac
import time
from collections import defaultdict, deque
from ipaddress import IPv4Address, ip_address

from fastapi import Depends, Header, HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import Settings, get_settings


def mask_ip(ip: str) -> str:
    """Public views never show full attacker IPs (a.b.x.x / first two IPv6 groups)."""
    addr = ip_address(ip)
    if isinstance(addr, IPv4Address):
        a, b, _, _ = ip.split(".")
        return f"{a}.{b}.x.x"
    return ":".join(addr.exploded.split(":")[:2]) + "::x"


def require_ingest_key(
    x_api_key: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> None:
    # Fail closed: no configured key means ingestion is off.
    if not settings.ingest_api_key:
        raise HTTPException(status_code=503, detail="Ingestion disabled")
    # Constant-time comparison to avoid leaking the key through timing.
    if not x_api_key or not hmac.compare_digest(x_api_key, settings.ingest_api_key):
        raise HTTPException(status_code=401, detail="Invalid API key")


# --- Minimal per-process sliding-window rate limiter -----------------------------------------
# Good enough for a single container. With multiple replicas, move this to Redis or the proxy.
_hits: dict[str, deque[float]] = defaultdict(deque)
_MAX_TRACKED_CLIENTS = 10_000


def reset_rate_limits() -> None:
    _hits.clear()


def rate_limit(request: Request, settings: Settings = Depends(get_settings)) -> None:
    if len(_hits) > _MAX_TRACKED_CLIENTS:  # crude memory guard against IP-spray
        _hits.clear()
    key = request.client.host if request.client else "unknown"
    now = time.monotonic()
    window = _hits[key]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= settings.public_rate_limit_per_minute:
        raise HTTPException(
            status_code=429, detail="Too many requests", headers={"Retry-After": "60"}
        )
    window.append(now)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, hsts: bool = False):
        super().__init__(app)
        self.hsts = hsts

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        if self.hsts:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response
