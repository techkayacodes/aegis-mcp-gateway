"""In-memory sliding-window rate limiter and constant-time API key verification."""

from __future__ import annotations

import hmac
import time
from collections import defaultdict, deque
from collections.abc import Callable


def verify_api_key(provided: str | None, expected: str) -> bool:
    """Verify API keys in constant time to prevent timing side channels."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


class SlidingWindowRateLimiter:
    """Simple per-client sliding-window rate limiter (requests per window_seconds)."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_requests = max(1, max_requests)
        self._window_seconds = window_seconds
        self._clock = clock
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, client_key: str) -> tuple[bool, int]:
        """Return (allowed, remaining_quota) for the given client."""
        now = self._clock()
        cutoff = now - self._window_seconds
        bucket = self._buckets[client_key]

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self._max_requests:
            return (False, 0)

        bucket.append(now)
        remaining = max(0, self._max_requests - len(bucket))
        return (True, remaining)

    def reset(self) -> None:
        self._buckets.clear()
