"""
PassGuard - Cyber Security Awareness Platform
=============================================

A privacy-first, single-page password strength analyzer, secure password /
passphrase generator, browser-local encrypted vault, k-Anonymity breach
checker, local activity dashboard, and cyber security awareness guide.

Privacy contract
----------------
* Raw passwords are NEVER sent to this Flask server by the analyzer.
* There is NO server-side database. Nothing typed or saved by the user is
  stored on the server or written to disk.
* Saved passwords live only in the browser, encrypted with AES-256-GCM using
  a key derived from the user's master password via PBKDF2-SHA256.
* Activity metadata (score, entropy, length, breach status, source) is kept
  only in the browser's localStorage.
* The HIBP proxy receives only the first 5 hex characters of a SHA-1 hash.

Run:
    python app.py

Production (Windows/Linux):
    waitress-serve --port=5000 app:app
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

APP_NAME = "PassGuard"
APP_VERSION = "2.0.0"

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
HIBP_TIMEOUT_SECONDS = 6
HIBP_CACHE_TTL_SECONDS = 6 * 60 * 60
HIBP_CACHE_MAX_ENTRIES = 512
HIBP_USER_AGENT = (
    "PassGuard/2.0 (cyber-security-awareness-demo; "
    "k-anonymity breach check; contact: local-admin)"
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def utc_now() -> datetime:
    """Timezone-aware UTC clock."""
    return datetime.now(timezone.utc)


def utc_iso(moment: datetime | None = None) -> str:
    """Serialize a UTC datetime as an ISO-8601 string with a trailing Z."""
    moment = moment or utc_now()
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


# ---------------------------------------------------------------------------
# Lightweight in-memory protections
# ---------------------------------------------------------------------------


class SlidingWindowLimiter:
    """Small thread-safe per-IP limiter; suitable for a single-process demo."""

    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                retry_after = max(1, int(self.window - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            # Opportunistic cleanup to stop unbounded growth.
            if len(self._hits) > 2048:
                for stale_key in list(self._hits):
                    if not self._hits[stale_key]:
                        del self._hits[stale_key]
            return True, 0


class TTLCache:
    """Thread-safe TTL cache used for HIBP range responses."""

    def __init__(self, ttl: int, max_entries: int) -> None:
        self.ttl = ttl
        self.max_entries = max_entries
        self._store: dict[str, tuple[float, str]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if expires_at <= now:
                self._store.pop(key, None)
                return None
            return value

    def set(self, key: str, value: str) -> None:
        now = time.monotonic()
        with self._lock:
            if key not in self._store and len(self._store) >= self.max_entries:
                # Drop the oldest-inserted entry (dicts preserve insertion order).
                oldest = next(iter(self._store), None)
                if oldest is not None:
                    self._store.pop(oldest, None)
            self._store[key] = (now + self.ttl, value)


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=32 * 1024,
        JSON_SORT_KEYS=False,
        HIBP_TIMEOUT=HIBP_TIMEOUT_SECONDS,
    )
    if test_config:
        app.config.update(test_config)

    hibp_limiter = SlidingWindowLimiter(limit=120, window_seconds=60)
    hibp_cache = TTLCache(HIBP_CACHE_TTL_SECONDS, HIBP_CACHE_MAX_ENTRIES)

    def client_key() -> str:
        # request.remote_addr is the direct peer. No proxy headers are trusted
        # by default, so this cannot be spoofed via X-Forwarded-For.
        return request.remote_addr or "unknown"

    def api_error(message: str, status: int, **extra: Any) -> tuple[Response, int]:
        payload: dict[str, Any] = {"ok": False, "error": message}
        payload.update(extra)
        return jsonify(payload), status

    # ------------------------------------------------------------------
    # Template helpers
    # ------------------------------------------------------------------
    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "current_year": utc_now().year,
        }

    # ------------------------------------------------------------------
    # Single-page app and legacy path redirects
    # ------------------------------------------------------------------
    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/awareness")
    def awareness_redirect() -> Response:
        return redirect("/#/awareness", code=302)

    @app.get("/dashboard")
    def dashboard_redirect() -> Response:
        return redirect("/#/dashboard", code=302)

    @app.get("/generator")
    def generator_redirect() -> Response:
        return redirect("/#/generator", code=302)

    @app.get("/vault")
    def vault_redirect() -> Response:
        return redirect("/#/vault", code=302)

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------
    @app.get("/health")
    def health() -> Response:
        return jsonify(
            {
                "status": "ok",
                "app": APP_NAME,
                "version": APP_VERSION,
                "storage": "browser-local",
                "time": utc_iso(),
            }
        )

    # ------------------------------------------------------------------
    # HIBP k-Anonymity proxy
    # ------------------------------------------------------------------
    @app.get("/api/hibp/range/<prefix>")
    def hibp_range(prefix: str) -> Response:
        """
        Proxy a single HIBP range request.

        The URL contains ONLY the first 5 hex characters of a SHA-1 hash.
        The full hash is never sent here, and the raw password never reaches
        this server. Responses are cached for a few hours to be polite to the
        free API and to survive short rate-limit windows.
        """
        if not re.fullmatch(r"[A-Fa-f0-9]{5}", prefix):
            return api_error("A HIBP prefix must be exactly 5 hex characters.", 400)

        allowed, retry_after = hibp_limiter.allow(client_key())
        if not allowed:
            response, status = api_error(
                "Breach service rate limit reached. Please try again shortly.",
                429,
            )
            response.headers["Retry-After"] = str(retry_after)
            return response, status

        normalized = prefix.upper()
        cached = hibp_cache.get(normalized)
        if cached is not None:
            return Response(
                cached,
                mimetype="text/plain",
                headers={
                    "X-HIBP-Cache": "hit",
                    "Cache-Control": "no-store",
                    "Access-Control-Allow-Origin": "*",
                },
            )

        try:
            upstream = requests.get(
                HIBP_RANGE_URL.format(prefix=normalized),
                headers={
                    "User-Agent": HIBP_USER_AGENT,
                    "Add-Padding": "true",
                    "Accept": "text/plain",
                },
                timeout=float(app.config["HIBP_TIMEOUT"]),
            )
        except requests.Timeout:
            return api_error(
                "The breach service timed out. Local analysis is unaffected.",
                504,
            )
        except requests.RequestException:
            return api_error(
                "The breach service is unreachable. Local analysis is unaffected.",
                502,
            )

        if upstream.status_code == 429:
            response, status = api_error(
                "The breach service is busy (rate limited). Try again shortly.",
                429,
            )
            retry_after_header = upstream.headers.get("Retry-After")
            if retry_after_header:
                response.headers["Retry-After"] = retry_after_header
            return response, status

        if upstream.status_code != 200:
            return api_error(
                "The breach service returned an unexpected response.", 502
            )

        text = upstream.text
        hibp_cache.set(normalized, text)
        return Response(
            text,
            mimetype="text/plain",
            headers={
                "X-HIBP-Cache": "miss",
                "Cache-Control": "no-store",
                "Access-Control-Allow-Origin": "*",
            },
        )

    # ------------------------------------------------------------------
    # Error handling and security headers
    # ------------------------------------------------------------------
    def render_error_page(code: int, title: str, message: str) -> tuple[str, int]:
        return (
            render_template(
                "index.html",
                error={"code": code, "title": title, "message": message},
            ),
            code,
        )

    @app.errorhandler(404)
    def not_found(_error: Exception):
        if request.path.startswith("/api/"):
            return api_error("Not found.", 404)
        return render_error_page(
            404,
            "Page not found",
            "That route does not exist. The shield held, though.",
        )

    @app.errorhandler(405)
    def method_not_allowed(_error: Exception):
        if request.path.startswith("/api/"):
            return api_error("Method not allowed.", 405)
        return render_error_page(
            405,
            "Method not allowed",
            "That action is not available on this page.",
        )

    @app.errorhandler(413)
    def payload_too_large(_error: Exception):
        if request.path.startswith("/api/"):
            return api_error("Request body is too large.", 413)
        return render_error_page(
            413,
            "Payload too large",
            "The request exceeded the allowed size.",
        )

    @app.errorhandler(500)
    def internal_error(_error: Exception):
        if request.path.startswith("/api/"):
            return api_error("An internal error occurred.", 500)
        return render_error_page(
            500,
            "Something went wrong",
            "The server hit an unexpected error. Please try again.",
        )

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "; ".join(
                [
                    "default-src 'self'",
                    "script-src 'self'",
                    "style-src 'self' 'unsafe-inline'",
                    "img-src 'self' data:",
                    "font-src 'self'",
                    "connect-src 'self' https://api.pwnedpasswords.com",
                    "object-src 'none'",
                    "base-uri 'self'",
                    "form-action 'self'",
                    "frame-ancestors 'none'",
                ]
            ),
        )
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        if request.path.startswith("/api/") or request.path == "/health":
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0").lower() in {"1", "true", "yes"}
    print(f"  PassGuard v{APP_VERSION} -> http://{host}:{port}")
    print("  No server-side database. Saved passwords stay encrypted in your browser.")
    app.run(host=host, port=port, debug=debug)
