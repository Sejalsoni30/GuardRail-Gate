"""Rate limiting, decision cache, and session risk history (In-Memory + Redis)."""

from __future__ import annotations

import json
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class RateLimitStatus:
    """Result of a rate-limit token check."""

    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int


class CacheBackend(Protocol):
    """Protocol for rate limiting, scan decision caching, and multi-turn session history."""

    def check_rate_limit(self, tenant_id: str, limit_rpm: int) -> RateLimitStatus: ...

    def get_cached_decision(self, cache_key: str) -> dict[str, Any] | None: ...

    def set_cached_decision(
        self, cache_key: str, payload: dict[str, Any], ttl_sec: int = 300
    ) -> None: ...

    def record_session_risk(self, session_id: str, risk_score: float) -> list[float]: ...


class InMemoryRateLimiterCache:
    """Thread-safe in-process sliding-window rate limiter and bounded LRU cache."""

    def __init__(self, max_cache_entries: int = 4096) -> None:
        self._lock = threading.RLock()
        self._windows: dict[str, deque[float]] = {}
        self._cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._max_cache_entries = max_cache_entries
        self._sessions: dict[str, deque[float]] = {}

    def check_rate_limit(self, tenant_id: str, limit_rpm: int) -> RateLimitStatus:
        now = time.time()
        cutoff = now - 60.0
        with self._lock:
            dq = self._windows.setdefault(tenant_id, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit_rpm:
                reset_sec = max(1, int(60.0 - (now - dq[0])))
                return RateLimitStatus(
                    allowed=False, limit=limit_rpm, remaining=0, reset_seconds=reset_sec
                )
            dq.append(now)
            remaining = max(0, limit_rpm - len(dq))
            return RateLimitStatus(
                allowed=True, limit=limit_rpm, remaining=remaining, reset_seconds=60
            )

    def get_cached_decision(self, cache_key: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            entry = self._cache.get(cache_key)
            if entry is None:
                return None
            expires_at, payload = entry
            if expires_at < now:
                del self._cache[cache_key]
                return None
            self._cache.move_to_end(cache_key)
            return dict(payload)

    def set_cached_decision(
        self, cache_key: str, payload: dict[str, Any], ttl_sec: int = 300
    ) -> None:
        expires_at = time.time() + max(1, ttl_sec)
        with self._lock:
            self._cache[cache_key] = (expires_at, dict(payload))
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self._max_cache_entries:
                self._cache.popitem(last=False)

    def record_session_risk(self, session_id: str, risk_score: float) -> list[float]:
        with self._lock:
            dq = self._sessions.setdefault(session_id, deque(maxlen=12))
            dq.append(risk_score)
            return list(dq)


class RedisRateLimiterCache:
    """Redis-backed rate limiter, decision cache, and multi-turn session history."""

    def __init__(self, redis_url: str) -> None:
        import redis

        self._client: redis.Redis = redis.Redis.from_url(
            redis_url, decode_responses=True, socket_timeout=1.5
        )

    def check_rate_limit(self, tenant_id: str, limit_rpm: int) -> RateLimitStatus:
        now = int(time.time())
        bucket = now // 60
        key = f"grg:rl:{tenant_id}:{bucket}"
        count = int(self._client.incr(key))
        if count == 1:
            self._client.expire(key, 65)
        allowed = count <= limit_rpm
        remaining = max(0, limit_rpm - count)
        reset_sec = max(1, 60 - (now % 60))
        return RateLimitStatus(
            allowed=allowed, limit=limit_rpm, remaining=remaining, reset_seconds=reset_sec
        )

    def get_cached_decision(self, cache_key: str) -> dict[str, Any] | None:
        raw = self._client.get(f"grg:cache:{cache_key}")
        if raw is None:
            return None
        parsed = json.loads(raw)
        return dict(parsed) if isinstance(parsed, dict) else None

    def set_cached_decision(
        self, cache_key: str, payload: dict[str, Any], ttl_sec: int = 300
    ) -> None:
        self._client.setex(f"grg:cache:{cache_key}", max(1, ttl_sec), json.dumps(payload))

    def record_session_risk(self, session_id: str, risk_score: float) -> list[float]:
        key = f"grg:sess:{session_id}"
        pipe = self._client.pipeline()
        pipe.rpush(key, str(risk_score))
        pipe.ltrim(key, -12, -1)
        pipe.expire(key, 3600)
        pipe.lrange(key, 0, -1)
        results = pipe.execute()
        raw_vals = results[-1]
        return [float(x) for x in raw_vals]
