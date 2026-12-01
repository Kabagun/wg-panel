"""Installation help, manifest, and offline assets for the panel."""

from flask import abort, jsonify, request, send_from_directory, session, url_for

from ..auth import _current_user, approved_required, login_required
from ..core import app, mutate_users
from ..ui import render_page

PLATFORMS = ("ios", "android")


@app.get("/pwa/install")
def pwa_install():
    platform = request.args.get("platform")
    if platform is None:
        platform_hint = request.headers.get("Sec-CH-UA-Platform", "").strip('"').lower()
        agent = request.user_agent.string.lower()
        desktop_ipad = "macintosh" in agent and "mobile/" in agent
        if platform_hint == "ios" or desktop_ipad or any(
            device in agent for device in ("iphone", "ipad", "ipod")
        ):
            platform = "ios"
        elif platform_hint == "android" or "android" in agent:
            platform = "android"
    _, user = _current_user()
    return render_page("pwa_install.html", "pwa_install_title", platforms=PLATFORMS,
                       auth_view=not (user and user.get("approved")),
                       platform=platform if platform in PLATFORMS else None)


@app.get("/manifest.webmanifest")
def pwa_manifest():
    response = jsonify(
        id="/", name="Kabagun VPN", short_name="Kabagun VPN",
        start_url=url_for("dashboard"), scope="/", display="standalone",
        theme_color="#101624", background_color="#101624",
        icons=[
            {"src": url_for("static", filename=filename, v="edge2"), "sizes": size,
             "type": "image/png", "purpose": purpose}
            for filename, size, purpose in (
                ("pwa-icon-192.png", "192x192", "any"),
                ("pwa-icon-512.png", "512x512", "any"),
                ("pwa-maskable-512.png", "512x512", "maskable"),
            )
        ],
    )
    response.mimetype = "application/manifest+json"
    response.headers["Cache-Control"] = "public, no-cache"
    return response


@app.get("/service-worker.js")
def pwa_service_worker():
    response = send_from_directory(app.static_folder, "service-worker.js", mimetype="text/javascript")
    response.headers["Service-Worker-Allowed"] = "/"
    response.headers["Cache-Control"] = "no-cache, max-age=0, must-revalidate"
    return response


@app.get("/pwa/offline")
def pwa_offline():
    response = send_from_directory(app.template_folder, "pwa_offline.html", mimetype="text/html")
    response.headers["Cache-Control"] = "public, no-cache"
    return response


# Demonstration screens only render local examples. They never dispatch device actions.
_TOUR_SCREENS = frozenset({
    "choose", "happ-routing", "wireguard-routing", "happ-compare", "wireguard-compare",
    "happ-name", "wireguard-name", "happ", "wireguard",
    "happ-settings", "wireguard-settings", "catalog",
})


@app.get("/tour/example")
@approved_required
def tour_example():
    screen = request.args.get("screen", "choose")
    if screen not in _TOUR_SCREENS:
        abort(404)
    return render_page("tour_example.html", "ui_tour_title", screen=screen)


@app.post("/tour/state")
@login_required
def tour_state():
    action = request.form.get("action")
    if action not in {"claim", "complete", "skip"}:
        abort(400)

    def record(users):
        user = users.get(session.get("user"))
        if (not user or not user.get("approved") or user.get("revoking")
                or user.get("account_id") != session.get("account_id")
                or user.get("session_version") != session.get("session_version")):
            abort(403)
        if action == "claim":
            if user.get("cabinet_tour_v1"):
                return False
            user["cabinet_tour_v1"] = "started"
            return True
        if user.get("cabinet_tour_v1") != "complete":
            user["cabinet_tour_v1"] = action
        return False

    return jsonify(start=mutate_users(record))
