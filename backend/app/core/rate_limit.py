"""Thread-safe in-memory sliding-window rate limiter."""

import time
from collections import defaultdict, deque
from threading import Lock


class SlidingWindowRateLimiter:
    """Tracks request timestamps per (bucket, client_ip) over a sliding window."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def check_and_record(
        self,
        *,
        bucket: str,
        client_key: str,
        max_requests: int,
        window_seconds: int,
    ) -> tuple[bool, int]:
        """
        Record a request if under quota.
        Returns (allowed, retry_after_seconds).
        """
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_key)

        with self._lock:
            queue = self._events[key]
            while queue and queue[0] <= cutoff:
                queue.popleft()

            if len(queue) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - queue[0])) + 1)
                return False, retry_after

            queue.append(now)
            return True, 0
