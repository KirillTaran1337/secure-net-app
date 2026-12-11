"""Обмеження частоти запитів: ковзне вікно для входу та token bucket для всього трафіку."""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Hashable


class SlidingWindowLimiter:
    """Не більше `limit` подій на ключ за останні `window` секунд."""

    def __init__(self, limit: int, window: int):
        self.limit = limit
        self.window = window
        self._hits: dict[Hashable, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: Hashable) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                retry = int(self.window - (now - q[0])) + 1
                return False, retry
            q.append(now)
            if len(self._hits) > 50_000:
                self._prune(now)
            return True, 0

    def reset(self, key: Hashable) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def _prune(self, now: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= self.window]:
            del self._hits[k]


class TokenBucket:
    """Середня швидкість `rate` запитів/с із допустимим сплеском `burst` на ключ (IP)."""

    def __init__(self, rate: float, burst: int):
        self.rate = rate
        self.burst = burst
        self._b: dict[Hashable, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: Hashable) -> tuple[bool, float]:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._b.get(key, (float(self.burst), now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens >= 1:
                self._b[key] = (tokens - 1, now)
                return True, 0.0
            self._b[key] = (tokens, now)
            if len(self._b) > 50_000:
                self._b = {k: v for k, v in self._b.items() if now - v[1] < 60}
            return False, (1 - tokens) / self.rate


class LogThrottle:
    """Пригнічує повторні записи в журнал (захист від переповнення логів під час флуду)."""

    def __init__(self, interval: float = 5.0):
        self.interval = interval
        self._state: dict[Hashable, tuple[float, int]] = {}
        self._lock = threading.Lock()

    def should_log(self, key: Hashable) -> int:
        """Повертає кількість пригнічених подій (>=1), якщо час писати запис, інакше 0."""
        now = time.monotonic()
        with self._lock:
            last, suppressed = self._state.get(key, (0.0, 0))
            if now - last >= self.interval:
                self._state[key] = (now, 0)
                return suppressed + 1
            self._state[key] = (last, suppressed + 1)
            return 0
