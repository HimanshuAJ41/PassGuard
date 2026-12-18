"""
PassGuard backend test suite
============================
Covers the browser-local, single-page architecture: one consolidated template,
no server-side database or persistence, the HIBP k-Anonymity proxy, security
headers, error pages, legacy redirects, and the removed API surface. Uses only
the standard library plus the app's runtime dependencies (Flask + requests).

Run from the PassGuard folder:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import app as app_module  # noqa: E402
from app import (  # noqa: E402
    APP_NAME,
    APP_VERSION,
    HIBP_CACHE_MAX_ENTRIES,
    HIBP_CACHE_TTL_SECONDS,
    HIBP_TIMEOUT_SECONDS,
    HIBP_USER_AGENT,
    SlidingWindowLimiter,
    TTLCache,
    create_app,
    utc_iso,
)

TEMPLATES_DIR = PROJECT_ROOT / "templates"
STATIC_JS_DIR = PROJECT_ROOT / "static" / "js"
STATIC_CSS_DIR = PROJECT_ROOT / "static" / "css"
STATIC_IMG_DIR = PROJECT_ROOT / "static" / "img"

INDEX_HTML_PATH = TEMPLATES_DIR / "index.html"
SINGLE_TEMPLATE_HTML = INDEX_HTML_PATH.read_text(encoding="utf-8")

SCRIPT_ORDER = [
    "js/main.js",
    "js/core.js",
    "js/hibp.js",
    "js/vault.js",
    "js/activity.js",
    "js/analyzer.js",
    "js/wordlist.js",
    "js/generator.js",
    "js/dashboard.js",
]

LEGACY_TEMPLATES = [
    "base.html",
    "dashboard.html",
    "awareness.html",
    "error.html",
]

VIEW_IDS = [
    "view-analyzer",
    "view-generator",
    "view-vault",
    "view-awareness",
    "view-dashboard",
]

EXPECTED_CSP = [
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

SAMPLE_RANGE_BODY = (
    "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n"
    "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n"
    "0123456789ABCDEF0123456789ABCDEF0:17\r\n"
)


def make_response(status: int = 200, text: str = "", headers: dict | None = None):
    """Build a real requests.Response without any network access."""
    response = requests.Response()
    response.status_code = status
    response._content = text.encode("utf-8")
    response.encoding = "utf-8"
    response.headers.update(headers or {})
    return response


class TemplateAndAssetTests(unittest.TestCase):
    """The UI is one consolidated SPA template with no DB or API leftovers."""

    def test_templates_directory_has_only_the_consolidated_index(self):
        names = sorted(path.name for path in TEMPLATES_DIR.iterdir())
        self.assertEqual(names, ["index.html"])
        for legacy in LEGACY_TEMPLATES:
            self.assertFalse((TEMPLATES_DIR / legacy).exists(), legacy)

    def test_consolidated_template_contains_every_view(self):
        html = SINGLE_TEMPLATE_HTML
        self.assertNotIn("{% extends", html)

        positions = []
        for view_id in VIEW_IDS:
            self.assertEqual(html.count('id="' + view_id + '"'), 1, view_id)
            positions.append(html.index('id="' + view_id + '"'))
            self.assertIn('data-view="' + view_id.removeprefix("view-") + '"', html)
        self.assertEqual(positions, sorted(positions))

        # Analyzer is visible by default; the other four views start hidden.
        self.assertNotIn('id="view-analyzer" data-view="analyzer" aria-label="Password analyzer" hidden', html)
        for route in ("generator", "vault", "awareness", "dashboard"):
            self.assertRegex(
                html,
                r'<section class="view" id="view-%s"[^>]*\bhidden\b' % route,
            )

    def test_navigation_uses_hash_routes(self):
        html = SINGLE_TEMPLATE_HTML
        for route in ("analyzer", "generator", "vault", "awareness", "dashboard"):
            self.assertIn('data-route-link="' + route + '"', html)
        self.assertEqual(len(re.findall(r'data-route-link="', html)), 5)

        # No server-rendered page links or removed API paths remain.
        for forbidden in (
            'href="/dashboard"',
            'href="/awareness"',
            'href="/generator"',
            'href="/vault"',
            "/api/stats",
            "/api/audits",
            "/api/audit",
            "/api/demo",
        ):
            self.assertNotIn(forbidden, html)

    def test_anchor_collision_is_resolved(self):
        html = SINGLE_TEMPLATE_HTML
        awareness_at = html.index('id="view-awareness"')
        dashboard_at = html.index('id="view-dashboard"')

        # #privacy lives in the Awareness Hub; the analyzer privacy section
        # uses #privacy-model so the two never collide.
        privacy_at = html.index('<section class="section" id="privacy">')
        self.assertTrue(awareness_at < privacy_at < dashboard_at)
        self.assertEqual(len(re.findall(r'\bid="privacy"', html)), 2)  # + 1 comment
        self.assertEqual(len(re.findall(r'<section\b[^>]*\bid="privacy"', html)), 1)
        self.assertEqual(len(re.findall(r'<section\b[^>]*\bid="privacy-model"', html)), 1)
        self.assertIn("<!-- 05 PRIVACY MODEL", html)

        analyzer_at = html.index('id="view-analyzer"')
        generator_at = html.index('id="view-generator"')
        self.assertTrue(analyzer_at < html.index('id="privacy-model"') < generator_at)
        self.assertIn('href="#/awareness#privacy"', html)
        self.assertNotIn('href="#privacy"', html)

    def test_analyzer_and_dashboard_buttons_use_local_labels(self):
        html = SINGLE_TEMPLATE_HTML
        self.assertIn("Log audit locally", html)
        self.assertIn("Save to vault", html)
        self.assertIn("Save to vault", html)
        self.assertNotIn("Log anonymized audit", html)
        self.assertNotIn("Save audit", html)

        # No demo/sample cleanup UI or SQLite copy left over.
        lowered = html.lower()
        for forbidden in ("sqlite", "demo-banner", "demo-count", "clear-demo-btn", "database.db"):
            self.assertNotIn(forbidden, lowered)

    def test_required_element_ids_are_present(self):
        html = SINGLE_TEMPLATE_HTML
        required_ids = [
            # Shared / header / hero
            "main-content", "site-header", "primary-nav", "nav-toggle",
            "hero-total", "hero-weak-pct", "hero-breached", "hero-live-count",
            "toast-stack", "modal-root",
            # Analyzer
            "password-input", "toggle-visibility", "clear-password",
            "strength-label", "strength-score", "strength-fill", "entropy-value",
            "cracktime-value", "length-value", "checklist", "pattern-alerts",
            "save-audit-btn", "save-vault-btn", "breach-panel", "breach-count",
            "breach-retry", "privacy-model",
            # Generator
            "tab-random", "tab-passphrase", "panel-random", "panel-passphrase",
            "gen-length", "gen-length-value", "opt-uppercase", "opt-lowercase",
            "opt-numbers", "opt-symbols", "opt-exclude-ambiguous",
            "phrase-words", "phrase-words-value", "opt-capitalize",
            "opt-append-number", "opt-append-symbol", "generated-value",
            "gen-entropy", "generate-btn", "copy-btn", "analyze-generated-btn",
            "save-generated-vault-btn",
            # Vault
            "vault-unsupported", "vault-setup", "vault-setup-form",
            "vault-master", "vault-master-confirm", "vault-setup-error",
            "vault-create-btn", "vault-locked", "vault-unlock-form",
            "vault-unlock-password", "vault-unlock-error", "vault-unlock-btn",
            "vault-reset-btn", "vault-unlocked", "vault-state-chip",
            "vault-hero-chip", "vault-pending-note", "vault-pending-text",
            "vault-lock-btn", "vault-add-btn", "vault-erase-btn", "vault-search",
            "vault-count", "vault-list", "vault-empty", "vault-empty-title",
            "vault-empty-copy", "vault-empty-add-btn", "vault-entry-form-wrap",
            "vault-entry-form", "vault-entry-heading", "vault-entry-id",
            "vault-site", "vault-username", "vault-password", "vault-notes",
            "vault-entry-error", "vault-save-entry", "vault-cancel-edit",
            "vault-master-toggle", "vault-master-confirm-toggle",
            "vault-unlock-toggle", "vault-password-toggle",
            # Dashboard
            "rating-chart", "activity-chart", "donut-total",
            "legend-weak", "legend-fair", "legend-strong",
            "legend-weak-count", "legend-fair-count", "legend-strong-count",
            "foot-strong", "foot-weak", "activity-range", "activity-peak",
            "activity-total", "stat-total", "stat-total-sub", "stat-entropy",
            "stat-avg-score", "entropy-meter-fill", "stat-weak-pct",
            "stat-weak-count", "stat-strong-pct", "weak-bar-weak",
            "weak-bar-fair", "weak-bar-strong", "stat-breached",
            "stat-breach-pct", "table-count", "table-count-unit",
            "audits-body", "refresh-dashboard", "refresh-table",
            "export-audits", "export-audits-foot", "clear-log-btn",
        ]
        for element_id in required_ids:
            self.assertIn('id="' + element_id + '"', html, element_id)

        # Removed elements must not remain.
        for removed in (
            "demo-banner", "demo-count", "clear-demo-btn",
            "save-token", "is-saving",
        ):
            self.assertNotIn('id="' + removed + '"', html, removed)

    def test_scripts_load_in_exact_deferred_order_and_no_inline_scripts(self):
        scripts = re.findall(
            r'<script\b([^>]*)>(.*?)</script>',
            SINGLE_TEMPLATE_HTML,
            flags=re.DOTALL | re.IGNORECASE,
        )
        self.assertEqual(len(scripts), len(SCRIPT_ORDER))

        for attrs, body in scripts:
            self.assertEqual(body.strip(), "", "inline script bodies are not allowed")
            self.assertRegex(attrs, r"\bdefer\b")

        srcs = [
            re.search(r'src="([^"]+)"', attrs).group(1) for attrs, _ in scripts
        ]
        for src, expected in zip(srcs, SCRIPT_ORDER):
            self.assertIn("url_for('static', filename='" + expected + "')", src)

        self.assertEqual(len(set(srcs)), len(srcs))

    def test_script_and_stylesheet_assets_exist(self):
        for script in SCRIPT_ORDER:
            self.assertTrue((PROJECT_ROOT / "static" / script).is_file(), script)
        self.assertTrue((STATIC_CSS_DIR / "style.css").is_file())
        self.assertTrue((STATIC_IMG_DIR / "favicon.svg").is_file())

        for static_path in re.findall(
            r"url_for\(\s*'static',\s*filename='([^']+)'\s*\)", SINGLE_TEMPLATE_HTML
        ):
            self.assertTrue((PROJECT_ROOT / "static" / static_path).is_file(), static_path)
        self.assertGreaterEqual(
            len(
                re.findall(
                    r"url_for\(\s*'static',\s*filename='([^']+)'\s*\)",
                    SINGLE_TEMPLATE_HTML,
                )
            ),
            11,
        )

    def test_no_sqlite_or_database_artifacts_in_source_tree(self):
        scannable = [PROJECT_ROOT / "app.py", INDEX_HTML_PATH]
        scannable.extend(sorted(STATIC_JS_DIR.glob("*.js")))
        scannable.extend(sorted(STATIC_CSS_DIR.glob("*.css")))

        for path in scannable:
            text = path.read_text(encoding="utf-8").lower()
            self.assertNotIn("sqlite", text, path.name)
            self.assertNotIn("database.db", text, path.name)

        for js_path in sorted(STATIC_JS_DIR.glob("*.js")):
            text = js_path.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"/api/(?:stats|audits|audit|demo)", text),
                js_path.name,
            )

        ignored_dirs = {".venv", "venv", "env", "__pycache__", ".git", "node_modules"}
        db_artifacts = []
        for pattern in ("*.db", "*.db-wal", "*.db-shm", "*.db-journal", "*.sqlite", "*.sqlite3"):
            for path in PROJECT_ROOT.rglob(pattern):
                if not ignored_dirs.intersection(path.parts):
                    db_artifacts.append(str(path.relative_to(PROJECT_ROOT)))
        self.assertEqual(db_artifacts, [])

    def test_vault_and_activity_modules_use_browser_local_storage_keys(self):
        vault_js = (STATIC_JS_DIR / "vault.js").read_text(encoding="utf-8")
        activity_js = (STATIC_JS_DIR / "activity.js").read_text(encoding="utf-8")

        self.assertIn("passguard.vault.v1", vault_js)
        self.assertIn("AES-GCM", vault_js)
        self.assertIn("PBKDF2", vault_js)
        self.assertIn("310000", vault_js)
        self.assertNotIn("fetch(", vault_js)
        self.assertNotIn("XMLHttpRequest", vault_js)
        self.assertNotIn("sendBeacon", vault_js)
        self.assertNotIn("api/", vault_js)

        self.assertIn("passguard.activity.v1", activity_js)
        self.assertIn("browser-local", activity_js)
        self.assertNotIn("fetch(", activity_js)
        self.assertNotIn("XMLHttpRequest", activity_js)

        # Vault persistence is ciphertext-only: no plaintext password field.
        self.assertIn("ciphertext", vault_js)
        self.assertIn("iv", vault_js)
        self.assertIn("salt", vault_js)

    def test_importing_app_does_not_import_sqlite3_or_touch_disk(self):
        code = (
            "import sys; "
            f"sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
            "import app; "
            "assert 'sqlite3' not in sys.modules, 'sqlite3 was imported'; "
            "print(app.APP_VERSION)"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), APP_VERSION)
        self.assertFalse((PROJECT_ROOT / "database.db").exists())


class SecurityHeaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app({"TESTING": True})
        cls.client = cls.app.test_client()

    def assert_security_headers(self, response):
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(
            response.headers.get("Referrer-Policy"),
            "strict-origin-when-cross-origin",
        )
        self.assertEqual(
            response.headers.get("Permissions-Policy"),
            "camera=(), microphone=(), geolocation=()",
        )
        csp = response.headers.get("Content-Security-Policy")
        self.assertIsNotNone(csp)
        directives = [part.strip() for part in csp.split(";")]
        self.assertEqual(directives, EXPECTED_CSP)
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertNotIn("'unsafe-inline'", csp.split("script-src")[1].split(";")[0])

    def test_index_headers_and_content(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.content_type.startswith("text/html"))
        self.assert_security_headers(response)
        self.assertIsNone(response.headers.get("Strict-Transport-Security"))

        html = response.get_data(as_text=True)
        self.assertIn('id="view-analyzer"', html)
        self.assertIn('id="view-dashboard"', html)
        self.assertIn("PassGuard", html)

    def test_https_request_gets_hsts(self):
        response = self.client.get("/", base_url="https://localhost")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers.get("Strict-Transport-Security"),
            "max-age=31536000; includeSubDomains",
        )

    def test_static_assets_are_served_with_security_headers(self):
        for filename in (
            "/static/css/style.css",
            "/static/js/main.js",
            "/static/js/vault.js",
            "/static/js/activity.js",
            "/static/js/dashboard.js",
            "/static/img/favicon.svg",
        ):
            response = self.client.get(filename)
            self.assertEqual(response.status_code, 200, filename)
            self.assert_security_headers(response)
            response.close()

    def test_unknown_template_route_does_not_leak_static_listing(self):
        self.assertEqual(self.client.get("/templates/").status_code, 404)
        self.assertEqual(self.client.get("/templates/index.html").status_code, 404)
        self.assertEqual(self.client.get("/app.py").status_code, 404)

    def test_health_endpoint_reports_browser_local_storage(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/json")
        self.assert_security_headers(response)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")

        payload = response.get_json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["app"], APP_NAME)
        self.assertEqual(payload["version"], APP_VERSION)
        self.assertEqual(payload["storage"], "browser-local")
        self.assertRegex(payload["time"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertNotIn("database", payload)
        self.assertNotIn("db", payload)
        self.assertEqual(
            set(payload),
            {"status", "app", "version", "storage", "time"},
        )


class LegacyRouteAndRemovedApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app({"TESTING": True})
        cls.client = cls.app.test_client()

    def test_legacy_paths_redirect_to_spa_routes(self):
        expected = {
            "/awareness": "/#/awareness",
            "/dashboard": "/#/dashboard",
            "/generator": "/#/generator",
            "/vault": "/#/vault",
        }
        for path, target in expected.items():
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertEqual(response.headers.get("Location"), target, path)
            response.close()

    def test_legacy_redirects_skip_the_explicit_index_view(self):
        response = self.client.get("/dashboard?days=30")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/#/dashboard"))
        response.close()

    def test_database_backed_api_routes_are_gone(self):
        cases = [
            ("GET", "/api/stats?days=14"),
            ("GET", "/api/stats"),
            ("GET", "/api/audits?limit=25"),
            ("GET", "/api/audits/export"),
            ("GET", "/api/audits/export?format=csv"),
            ("POST", "/api/audit"),
            ("POST", "/api/audit", {"password": "hunter2", "score": 10}),
            ("POST", "/api/demo/clear"),
            ("DELETE", "/api/audits"),
        ]
        for method, path, *payload in cases:
            with self.subTest(method=method, path=path):
                response = self.client.open(
                    path,
                    method=method,
                    json=payload[0] if payload else None,
                )
                self.assertEqual(response.status_code, 404)
                self.assertEqual(response.mimetype, "application/json")
                self.assertEqual(response.headers.get("Cache-Control"), "no-store")
                self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
                body = response.get_json()
                self.assertIs(body["ok"], False)
                self.assertEqual(body["error"], "Not found.")

    def test_api_unknown_route_returns_json_404(self):
        response = self.client.get("/api/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.mimetype, "application/json")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        self.assertEqual(response.get_json(), {"ok": False, "error": "Not found."})

    def test_api_method_not_allowed_returns_json_405(self):
        response = self.client.post("/api/hibp/range/ABCDE")
        self.assertEqual(response.status_code, 405)
        self.assertEqual(response.mimetype, "application/json")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        self.assertEqual(
            response.get_json(), {"ok": False, "error": "Method not allowed."}
        )


class ErrorPageTests(unittest.TestCase):
    def test_404_renders_error_state_inside_the_single_template(self):
        app = create_app({"TESTING": True})
        client = app.test_client()
        response = client.get("/this-route-does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertTrue(response.content_type.startswith("text/html"))

        html = response.get_data(as_text=True)
        self.assertEqual(html.count('id="main-content"'), 1)
        self.assertIn("error-page", html)
        self.assertIn("Page not found", html)
        self.assertIn("404", html)
        self.assertIn('href="#/analyzer"', html)
        self.assertIn('href="#/dashboard"', html)
        # App views are omitted while the error state is shown.
        self.assertNotIn('id="app"', html)
        for view_id in VIEW_IDS:
            self.assertNotIn('id="' + view_id + '"', html)
        self.assertIn("noindex", html)
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")

    def test_405_non_api_returns_html_error_page(self):
        app = create_app({"TESTING": True})
        client = app.test_client()
        response = client.post("/health")
        self.assertEqual(response.status_code, 405)
        self.assertTrue(response.content_type.startswith("text/html"))
        html = response.get_data(as_text=True)
        self.assertIn("Method not allowed", html)
        self.assertNotIn('id="view-analyzer"', html)

    def test_413_and_500_handlers_for_html_and_api_paths(self):
        # Add tiny routes to a fresh app so a real oversized body and a real
        # exception exercise the registered 413 and 500 handlers.
        app = create_app()
        app.config.update(TESTING=False, PROPAGATE_EXCEPTIONS=False)
        app.logger.disabled = True

        @app.post("/__test/echo")
        def _echo():
            from flask import request

            return request.get_data() or b"ok"

        @app.post("/api/__test/echo")
        def _api_echo():
            from flask import request

            return request.get_data() or b"ok"

        @app.get("/__test/boom")
        def _boom():
            raise RuntimeError("boom for test")

        @app.get("/api/__test/boom")
        def _api_boom():
            raise RuntimeError("boom for test")

        client = app.test_client()
        big_body = b"x" * (app.config["MAX_CONTENT_LENGTH"] + 100)

        html_413 = client.post("/__test/echo", data=big_body)
        self.assertEqual(html_413.status_code, 413)
        self.assertTrue(html_413.content_type.startswith("text/html"))
        self.assertIn("Payload too large", html_413.get_data(as_text=True))
        self.assertNotIn('id="view-analyzer"', html_413.get_data(as_text=True))

        api_413 = client.post("/api/__test/echo", data=big_body)
        self.assertEqual(api_413.status_code, 413)
        self.assertEqual(api_413.mimetype, "application/json")
        self.assertEqual(
            api_413.get_json(), {"ok": False, "error": "Request body is too large."}
        )
        self.assertEqual(api_413.headers.get("Cache-Control"), "no-store")

        html_500 = client.get("/__test/boom")
        self.assertEqual(html_500.status_code, 500)
        self.assertTrue(html_500.content_type.startswith("text/html"))
        self.assertIn("Something went wrong", html_500.get_data(as_text=True))
        self.assertNotIn("boom for test", html_500.get_data(as_text=True))

        api_500 = client.get("/api/__test/boom")
        self.assertEqual(api_500.status_code, 500)
        self.assertEqual(api_500.mimetype, "application/json")
        self.assertEqual(
            api_500.get_json(), {"ok": False, "error": "An internal error occurred."}
        )
        self.assertEqual(api_500.headers.get("Cache-Control"), "no-store")

    def test_max_content_length_is_32_kib(self):
        app = create_app()
        self.assertEqual(app.config["MAX_CONTENT_LENGTH"], 32 * 1024)


class HelpersAndCacheTests(unittest.TestCase):
    def test_utc_iso_format(self):
        self.assertRegex(utc_iso(), r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_ttl_cache_hit_expiry_and_eviction(self):
        cache = TTLCache(ttl=60, max_entries=2)
        with mock.patch("app.time.monotonic", return_value=100.0):
            self.assertIsNone(cache.get("AAAAA"))
            cache.set("AAAAA", "one")
            cache.set("BBBBB", "two")
            self.assertEqual(cache.get("AAAAA"), "one")
            self.assertEqual(cache.get("BBBBB"), "two")

            # Adding a third entry evicts the oldest-inserted key.
            cache.set("CCCCC", "three")
            self.assertEqual(cache.get("CCCCC"), "three")
            self.assertIsNone(cache.get("AAAAA"))
            self.assertEqual(cache.get("BBBBB"), "two")

        # Not yet expired at 159.9, expired at 160.
        with mock.patch("app.time.monotonic", return_value=159.9):
            self.assertEqual(cache.get("BBBBB"), "two")
        with mock.patch("app.time.monotonic", return_value=160.0):
            self.assertIsNone(cache.get("BBBBB"))
            self.assertIsNone(cache.get("CCCCC"))

        # Setting an existing key must not count as a new slot.
        cache = TTLCache(ttl=60, max_entries=2)
        with mock.patch("app.time.monotonic", return_value=10.0):
            cache.set("AAAAA", "one")
            cache.set("BBBBB", "two")
            cache.set("AAAAA", "one-updated")
            self.assertEqual(cache.get("AAAAA"), "one-updated")
            self.assertEqual(cache.get("BBBBB"), "two")

    def test_sliding_window_limiter(self):
        limiter = SlidingWindowLimiter(limit=2, window_seconds=60)
        with mock.patch("app.time.monotonic", return_value=10.0):
            self.assertEqual(limiter.allow("1.2.3.4"), (True, 0))
        with mock.patch("app.time.monotonic", return_value=11.0):
            self.assertEqual(limiter.allow("1.2.3.4"), (True, 0))
        with mock.patch("app.time.monotonic", return_value=12.0):
            allowed, retry_after = limiter.allow("1.2.3.4")
            self.assertFalse(allowed)
            self.assertEqual(retry_after, 58)
            self.assertEqual(limiter.allow("5.6.7.8"), (True, 0))
        with mock.patch("app.time.monotonic", return_value=70.5):
            self.assertEqual(limiter.allow("1.2.3.4"), (True, 0))

    def test_constants(self):
        self.assertEqual(HIBP_TIMEOUT_SECONDS, 6)
        self.assertEqual(HIBP_CACHE_TTL_SECONDS, 6 * 60 * 60)
        self.assertEqual(HIBP_CACHE_MAX_ENTRIES, 512)
        self.assertIn("PassGuard", HIBP_USER_AGENT)


class HibpProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.maxDiff = None

    def setUp(self):
        self.app = create_app({"TESTING": True})
        self.client = self.app.test_client()

    def test_invalid_prefixes_are_rejected_without_upstream_calls(self):
        invalid = [
            "ABCD",       # too short
            "ABCDEF",     # too long
            "ABCDZ",      # non-hex letter
            "ZZZZZ",      # non-hex letters
            "abcdg",      # non-hex letter
            "%20ABCD",    # leading whitespace
            "ABC%20",     # trailing whitespace
            "----",       # punctuation
        ]
        for prefix in invalid:
            with self.subTest(prefix=prefix):
                with mock.patch("app.requests.get") as mock_get:
                    response = self.client.get("/api/hibp/range/" + prefix)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.mimetype, "application/json")
                self.assertEqual(response.headers.get("Cache-Control"), "no-store")
                payload = response.get_json()
                self.assertIs(payload["ok"], False)
                self.assertIn("5 hex characters", payload["error"])
                mock_get.assert_not_called()

    def test_valid_lowercase_prefix_is_uppercased_cached_and_padded(self):
        with mock.patch(
            "app.requests.get", return_value=make_response(200, SAMPLE_RANGE_BODY)
        ) as mock_get:
            first = self.client.get("/api/hibp/range/21bd1")

        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.get_data(as_text=True), SAMPLE_RANGE_BODY)
        self.assertEqual(first.mimetype, "text/plain")
        self.assertEqual(first.headers.get("X-HIBP-Cache"), "miss")
        self.assertEqual(first.headers.get("Cache-Control"), "no-store")
        self.assertEqual(first.headers.get("Access-Control-Allow-Origin"), "*")

        mock_get.assert_called_once()
        args, kwargs = mock_get.call_args
        self.assertEqual(args[0], "https://api.pwnedpasswords.com/range/21BD1")
        self.assertEqual(kwargs["headers"]["Add-Padding"], "true")
        self.assertEqual(kwargs["headers"]["User-Agent"], HIBP_USER_AGENT)
        self.assertEqual(kwargs["headers"]["Accept"], "text/plain")
        self.assertEqual(kwargs["timeout"], float(HIBP_TIMEOUT_SECONDS))

        # A second request (different case) is served from the cache.
        with mock.patch("app.requests.get") as second_get:
            second = self.client.get("/api/hibp/range/21BD1")
        second_get.assert_not_called()
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.get_data(as_text=True), SAMPLE_RANGE_BODY)
        self.assertEqual(second.headers.get("X-HIBP-Cache"), "hit")
        self.assertEqual(second.headers.get("Cache-Control"), "no-store")
        self.assertEqual(second.headers.get("Access-Control-Allow-Origin"), "*")

        # Mixed-case variant also hits the cache.
        with mock.patch("app.requests.get") as third_get:
            third = self.client.get("/api/hibp/range/21Bd1")
        third_get.assert_not_called()
        self.assertEqual(third.headers.get("X-HIBP-Cache"), "hit")

    def test_cache_hit_after_fresh_app_uses_normalized_prefix_key(self):
        self.app = create_app({"TESTING": True, "HIBP_TIMEOUT": 2.5})
        client = self.app.test_client()
        with mock.patch(
            "app.requests.get", return_value=make_response(200, SAMPLE_RANGE_BODY)
        ) as mock_get:
            response = client.get("/api/hibp/range/abcde")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(mock_get.call_args.kwargs["timeout"], 2.5)

    def test_upstream_timeout_returns_504_and_is_not_cached(self):
        with mock.patch("app.requests.get", side_effect=requests.Timeout("slow")) as mock_get:
            first = self.client.get("/api/hibp/range/ABCDE")
            second = self.client.get("/api/hibp/range/ABCDE")

        self.assertEqual(first.status_code, 504)
        self.assertEqual(first.mimetype, "application/json")
        self.assertEqual(first.headers.get("Cache-Control"), "no-store")
        self.assertEqual(first.get_json()["ok"], False)
        self.assertIn("timed out", first.get_json()["error"])
        self.assertEqual(second.status_code, 504)
        self.assertEqual(mock_get.call_count, 2)

    def test_upstream_connection_error_returns_502_and_is_not_cached(self):
        with mock.patch(
            "app.requests.get", side_effect=requests.ConnectionError("offline")
        ) as mock_get:
            first = self.client.get("/api/hibp/range/ABCDE")
            second = self.client.get("/api/hibp/range/ABCDE")

        self.assertEqual(first.status_code, 502)
        self.assertEqual(first.mimetype, "application/json")
        self.assertEqual(first.headers.get("Cache-Control"), "no-store")
        self.assertIn("unreachable", first.get_json()["error"])
        self.assertEqual(second.status_code, 502)
        self.assertEqual(mock_get.call_count, 2)

    def test_upstream_429_is_forwarded_with_retry_after_and_not_cached(self):
        upstream_429 = make_response(429, "", {"Retry-After": "37"})
        with mock.patch("app.requests.get", return_value=upstream_429) as mock_get:
            first = self.client.get("/api/hibp/range/ABCDE")
            second = self.client.get("/api/hibp/range/ABCDE")

        self.assertEqual(first.status_code, 429)
        self.assertEqual(first.mimetype, "application/json")
        self.assertEqual(first.headers.get("Retry-After"), "37")
        self.assertEqual(first.headers.get("Cache-Control"), "no-store")
        self.assertEqual(first.get_json()["ok"], False)
        self.assertIn("rate limited", first.get_json()["error"])
        self.assertEqual(second.status_code, 429)
        self.assertEqual(mock_get.call_count, 2)

    def test_upstream_429_without_retry_after_header(self):
        with mock.patch("app.requests.get", return_value=make_response(429, "")):
            response = self.client.get("/api/hibp/range/ABCDE")
        self.assertEqual(response.status_code, 429)
        self.assertIsNone(response.headers.get("Retry-After"))
        self.assertEqual(response.get_json()["ok"], False)

    def test_upstream_non_200_returns_502_without_caching(self):
        for status in (400, 404, 500, 503):
            with self.subTest(status=status):
                app = create_app({"TESTING": True})
                client = app.test_client()
                with mock.patch(
                    "app.requests.get", return_value=make_response(status, "nope")
                ) as mock_get:
                    first = client.get("/api/hibp/range/ABCDE")
                    second = client.get("/api/hibp/range/ABCDE")
                self.assertEqual(first.status_code, 502)
                self.assertEqual(first.mimetype, "application/json")
                self.assertEqual(first.headers.get("Cache-Control"), "no-store")
                self.assertIn("unexpected response", first.get_json()["error"])
                self.assertEqual(second.status_code, 502)
                self.assertEqual(mock_get.call_count, 2)

    def test_empty_upstream_200_body_is_allowed_and_cached(self):
        with mock.patch("app.requests.get", return_value=make_response(200, "")):
            first = self.client.get("/api/hibp/range/ABCDE")
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.get_data(as_text=True), "")
        self.assertEqual(first.headers.get("X-HIBP-Cache"), "miss")

    def test_hibp_proxy_rate_limit_returns_429_with_retry_after(self):
        app = create_app({"TESTING": True})
        client = app.test_client()
        with mock.patch(
            "app.requests.get", return_value=make_response(200, SAMPLE_RANGE_BODY)
        ) as mock_get:
            for _ in range(120):
                response = client.get("/api/hibp/range/ABCDE")
                self.assertEqual(response.status_code, 200)
            limited = client.get("/api/hibp/range/ABCDE")

            # A separate client address still has its own bucket.
            other_client = client.get(
                "/api/hibp/range/ABCDE",
                environ_base={"REMOTE_ADDR": "10.0.0.9"},
            )

        self.assertEqual(mock_get.call_count, 1)
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.mimetype, "application/json")
        self.assertEqual(limited.headers.get("Cache-Control"), "no-store")
        self.assertEqual(limited.get_json()["ok"], False)
        self.assertIn("rate limit", limited.get_json()["error"].lower())
        retry_after = limited.headers.get("Retry-After")
        self.assertIsNotNone(retry_after)
        self.assertGreaterEqual(int(retry_after), 1)
        self.assertLessEqual(int(retry_after), 60)

        self.assertEqual(other_client.status_code, 200)
        self.assertEqual(other_client.headers.get("X-HIBP-Cache"), "hit")


class AppFactoryTests(unittest.TestCase):
    def test_create_app_is_reusable_and_test_config_applies(self):
        app = create_app({"TESTING": True, "HIBP_TIMEOUT": 1.5, "MAX_CONTENT_LENGTH": 2048})
        self.assertTrue(app.config["TESTING"])
        self.assertEqual(app.config["HIBP_TIMEOUT"], 1.5)
        self.assertEqual(app.config["MAX_CONTENT_LENGTH"], 2048)
        self.assertIs(app_module.app, app_module.app)

    def test_module_level_app_serves_template(self):
        client = app_module.app.test_client()
        response = client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("view-analyzer", response.get_data(as_text=True))
        response.close()

    def test_health_time_and_globals(self):
        from datetime import datetime, timezone

        from flask import render_template_string

        app = create_app({"TESTING": True})
        with app.test_request_context("/"):
            rendered = render_template_string(
                "{{ app_name }}|{{ app_version }}|{{ current_year }}"
            )
        self.assertEqual(
            rendered,
            f"{APP_NAME}|{APP_VERSION}|{datetime.now(timezone.utc).year}",
        )


if __name__ == "__main__":
    unittest.main()
