"""A minimal per-provider rate limiter.

It spaces calls so a provider's free-tier limit (e.g. VirusTotal public: 4/min) is
respected. ``now`` and ``sleep`` are injected, so tests drive it with a fake clock
and a no-op sleep and never actually wait.
"""

from __future__ import annotations

import time


class RateLimiter:
    """Enforces a minimum interval between successive ``acquire()`` calls."""

    def __init__(self, per_minute: int, now=time.monotonic, sleep=time.sleep):
        self.min_interval = 60.0 / per_minute if per_minute > 0 else 0.0
        self._now = now
        self._sleep = sleep
        self._last: float | None = None

    def acquire(self) -> None:
        if self.min_interval <= 0:
            return
        if self._last is not None:
            wait = self.min_interval - (self._now() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._now()
