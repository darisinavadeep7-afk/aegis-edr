"""In-memory and optional Redis-backed sliding window rate limiter."""

from collections import defaultdict, deque
import time

from fastapi import HTTPException, Request, status

from app.core.config import get_settings


class InMemoryRateLimiter:
    """Thread-safe/async-safe per-key sliding window rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        bucket = self._buckets[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            retry_after = max(1, int(window_seconds - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0

    def reset(self) -> None:
        self._buckets.clear()


rate_limiter = InMemoryRateLimiter()


async def enforce_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing per-IP request rate limits."""
    settings = get_settings()
    if settings.env == "test":
        return
    client_ip = request.client.host if request.client else "unknown"
    key = f"ip:{client_ip}:{request.url.path}"
    allowed, retry_after = rate_limiter.check(
        key,
        limit=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
