from time import monotonic

from flask import g, redirect, request, url_for

from .auth import _current_user
from .core import _request_slots, app
from .dns_enforcement import SafeDnsEnforcementError
from .security import validate_csrf


@app.errorhandler(SafeDnsEnforcementError)
def safe_dns_unavailable(_error):
    return "Safe internet configuration is unavailable. Contact the server administrator.", 503


@app.before_request
def limit_concurrent_requests():
    if request.method == "POST" and request.endpoint in {"tg_webhook", "register", "forgot", "reset_password"}:
        g.notification_started = monotonic()
    if not _request_slots.acquire(blocking=False):
        return "Server is busy. Please retry in a moment.", 503, {"Retry-After": "5"}
    g._request_slot_acquired = True
    return None


@app.before_request
def redirect_authenticated_login():
    if request.endpoint != "login" or request.method not in {"GET", "HEAD", "POST"}:
        return None
    username, _user = _current_user()
    if username:
        # A repeated/stale login form must only navigate the existing account.
        # Return before CSRF and credential processing; no session state changes.
        return redirect(url_for("dashboard"), code=303 if request.method == "POST" else 302)
    return None


@app.before_request
def enforce_csrf():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.endpoint != "tg_webhook":
        validate_csrf()


@app.after_request
def add_security_headers(response):
    if (started := getattr(g, "notification_started", None)) is not None:
        elapsed = (monotonic() - started) * 1000
        print(f"notification_request route={request.endpoint} status={response.status_code} duration_ms={elapsed:.1f}", flush=True)
    response.headers.setdefault("Cache-Control", "no-store, private, max-age=0")
    response.headers.setdefault("Pragma", "no-cache")
    response.headers.setdefault("Expires", "0")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'",
    )
    return response

@app.teardown_request
def release_concurrent_requests(_exc):
    if getattr(g, "_request_slot_acquired", False):
        g._request_slot_acquired = False
        _request_slots.release()
