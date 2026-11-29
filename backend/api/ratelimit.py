"""Per-user request limits for the dashboard API (Phase 11, docs/threat-model.md).

Every API caller is an authenticated person (IAP), so the limit is keyed on the verified
e-mail, not on an IP address (behind IAP and the dashboard proxy all requests come from
the same few addresses). It bounds what one compromised or misbehaving session can do:
reads (BigQuery queries cost money) and state changes (finding status, remediation
approval) have separate budgets.

Fixed one-minute windows, kept in memory per Cloud Run instance: with max_instances = N a
user can get at most N times the limit. That is enough for an abuse brake; a shared store
(e.g. Firestore or Memorystore) would be needed for an exact global limit.
"""

import math
import threading
import time
from collections.abc import Callable

from fastapi import HTTPException


class RateLimiter:
    def __init__(self, limit: int, window_seconds: float = 60.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._counts: dict[str, tuple[int, int]] = {}  # key -> (window index, count)

    def check(self, key: str) -> None:
        """Count one request for `key`; raise 429 with Retry-After when over the limit."""
        if self.limit <= 0:
            return
        now = self._clock()
        window = int(now // self.window)
        with self._lock:
            if len(self._counts) > 10_000:  # forget old windows; bounded memory
                self._counts = {k: v for k, v in self._counts.items() if v[0] == window}
            start, count = self._counts.get(key, (window, 0))
            if start != window:
                count = 0
            count += 1
            self._counts[key] = (window, count)
        if count > self.limit:
            retry = max(1, math.ceil((window + 1) * self.window - now))
            raise HTTPException(
                status_code=429,
                detail="too many requests; try again later",
                headers={"Retry-After": str(retry)},
            )
