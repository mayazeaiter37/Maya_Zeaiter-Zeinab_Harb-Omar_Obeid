# Rate limiting and throttling (Sprint II, Professional Enhancement 2)
# Maya Zeaiter
#
# Sliding-window limiter kept in process memory. Each protected endpoint gets a limit "<count>/<seconds>"
# read from configuration (e.g. LOGIN_RATE_LIMIT=5/60). When the limit is exceeded the request is rejected
# with HTTP 429, a Retry-After header and an audit-log entry. Every response of a limited endpoint carries
# X-RateLimit-Limit / X-RateLimit-Remaining headers so clients can slow down before being blocked.
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import current_app, g, request

from common import ApiError, write_log


def parse_limit(text):
    """'5/60' -> (5, 60). Raises ValueError for anything else."""
    count, _, window = str(text).partition("/")
    count, window = int(count), int(window)
    if count <= 0 or window <= 0:
        raise ValueError(f"Rate limit must be '<count>/<seconds>' with positive numbers, got '{text}'")
    return count, window


class SlidingWindowLimiter:
    def __init__(self, clock=time.monotonic):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()
        self._clock = clock

    def hit(self, key, limit, window):
        """Record one request for `key`. Returns (allowed, remaining, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                retry_after = max(1, int(hits[0] + window - now + 0.999))
                return False, 0, retry_after
            hits.append(now)
            return True, limit - len(hits), 0

    def reset(self):
        with self._lock:
            self._hits.clear()


def get_limiter():
    return current_app.extensions.setdefault("rate_limiter", SlidingWindowLimiter())


def _client_ip():
    # Behind a trusted proxy the real client address is the first X-Forwarded-For entry
    forwarded = request.headers.get("X-Forwarded-For", "")
    return forwarded.split(",")[0].strip() if forwarded else (request.remote_addr or "unknown")


def by_ip():
    return f"ip:{_client_ip()}"


def by_ip_and_username():
    """Login: limit guesses against ONE account from one address (credential stuffing / brute force),
    without letting one user's typos lock out colleagues behind the same NAT address."""
    data = request.get_json(silent=True)
    name = data.get("username") if isinstance(data, dict) else None
    name = name.strip().lower() if isinstance(name, str) else "-"
    return f"{by_ip()}|login:{name}"


def by_user_or_ip():
    user = g.get("current_user")
    return f"user:{user['user_id']}" if user else by_ip()


def rate_limit(config_key, key_func=by_ip, scope=None, service="Users and Identity Management"):
    """Decorator. `config_key` names the app.config entry holding '<count>/<seconds>'."""

    def decorator(view):
        bucket = scope or view.__name__

        @wraps(view)
        def wrapper(*args, **kwargs):
            if not current_app.config.get("RATE_LIMIT_ENABLED", True):
                return view(*args, **kwargs)
            limit, window = parse_limit(current_app.config[config_key])
            client = key_func()
            allowed, remaining, retry_after = get_limiter().hit(f"{bucket}|{client}", limit, window)
            g.rate_limit_headers = {"X-RateLimit-Limit": f"{limit};w={window}",
                                    "X-RateLimit-Remaining": str(remaining)}
            if not allowed:
                user = g.get("current_user")
                write_log(user["user_id"] if user else None, "RATE_LIMIT_EXCEEDED",
                          f"{request.method} {request.path} blocked for {client}: more than {limit} "
                          f"requests in {window}s", "Warning", service)
                g.rate_limit_headers["Retry-After"] = str(retry_after)
                raise ApiError(f"Too many requests: limit is {limit} per {window} seconds. "
                               f"Retry after {retry_after} seconds", 429,
                               {"limit": limit, "window_seconds": window, "retry_after_seconds": retry_after})
            return view(*args, **kwargs)

        return wrapper

    return decorator


def register_rate_limit_headers(app):
    @app.after_request
    def add_headers(response):
        for name, value in (g.get("rate_limit_headers") or {}).items():
            response.headers[name] = value
        return response
