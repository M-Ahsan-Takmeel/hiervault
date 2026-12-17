# OWNER: Amina (Security + Testing layer)
# PURPOSE: per-IP sliding-window rate limiting (SECURE_MODE only). In-memory: fine for a single-process prototype.
import functools
import threading
import time
from collections import defaultdict, deque

from flask import jsonify, make_response, request

from app.security import events
from app.security.common import client_ip, secure_mode, wants_json


class SlidingWindowLimiter:
    def __init__(self):
        self._hits = defaultdict(deque)
        self._logged = {}
        self._lock = threading.Lock()

    def hit(self, key, limit, window):
        """Returns (allowed, retry_after_seconds). Blocked attempts are NOT recorded,
        so an attacker cannot extend the block by hammering."""
        t = time.monotonic()
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= t - window:
                dq.popleft()
            if len(dq) >= limit:
                return False, int(dq[0] + window - t) + 1
            dq.append(t)
            if len(self._hits) > 10000:   # keep memory bounded
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= t - window]:
                    self._hits.pop(k, None)
            return True, 0

    def should_log(self, key, window):
        """Log a block at most once per window so a flood cannot flood the audit log."""
        t = time.monotonic()
        with self._lock:
            last = self._logged.get(key)
            if last is None or t - last >= window:
                self._logged[key] = t
                return True
            return False

    def reset(self):
        with self._lock:
            self._hits.clear()
            self._logged.clear()


limiter = SlidingWindowLimiter()


def rate_limit(limit, window, scope="default", methods=("POST",)):
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if secure_mode() and request.method in methods:
                key = f"{scope}:{client_ip()}"
                allowed, retry_after = limiter.hit(key, limit, window)
                if not allowed:
                    if limiter.should_log(key, window):
                        events.log(None, "RATE_LIMITED", None, "DENIED", f"{scope} limit from {client_ip()}")
                    msg = "Too many requests. Please slow down."
                    if wants_json():
                        response = make_response(jsonify(ok=False, error=msg), 429)
                    else:
                        response = make_response(msg, 429)
                    response.headers["Retry-After"] = str(retry_after)
                    return response
            return view(*args, **kwargs)
        return wrapped
    return decorator
