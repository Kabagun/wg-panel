"""Public PWA installation assets and fail-closed offline behavior."""
# Imported shared pytest fixtures intentionally shadow test arguments.
# ruff: noqa: F811

import shutil
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from test_add_device_ui import browser, runtime  # noqa: F401
from test_dashboard import DashboardHTML

from wg_panel import app, core, traffic
from wg_panel.i18n import t
from wg_panel.ui import render_page


def test_public_manifest_has_installable_root_scope_and_valid_icons():
    browser = app.test_client()
    response = browser.get("/manifest.webmanifest")
    assert response.status_code == 200
    assert response.mimetype == "application/manifest+json"
    assert response.headers["Cache-Control"] == "public, no-cache"
    assert "Set-Cookie" not in response.headers
    manifest = response.json
    assert manifest["id"] == manifest["scope"] == "/"
    assert manifest["start_url"] == "/dashboard"
    assert manifest["display"] == "standalone"
    assert manifest["name"] == manifest["short_name"] == "Kabagun VPN"
    assert manifest["theme_color"] == manifest["background_color"] == "#101624"
    icons = {}
    for icon in manifest["icons"]:
        assert icon["src"].startswith("/static/")
        assert icon["type"] == "image/png"
        asset = browser.get(icon["src"])
        assert asset.status_code == 200 and asset.mimetype == "image/png"
        assert asset.data[:8] == b"\x89PNG\r\n\x1a\n"
        assert asset.data[12:16] == b"IHDR"
        width, height, depth, color = struct.unpack(">IIBB", asset.data[16:26])
        assert icon["sizes"] == f"{width}x{height}"
        assert depth == 8
        assert color == 2  # Every launcher receives an opaque full-bleed icon.
        icons[(icon["purpose"], width)] = height
    assert icons == {("any", 192): 192, ("any", 512): 512, ("maskable", 512): 512}


def test_worker_headers_and_generic_offline_response_are_public():
    browser = app.test_client()
    worker = browser.get("/service-worker.js")
    assert worker.status_code == 200 and worker.mimetype == "text/javascript"
    assert worker.headers["Service-Worker-Allowed"] == "/"
    assert set(worker.headers["Cache-Control"].split(", ")) == {
        "no-cache", "max-age=0", "must-revalidate",
    }
    offline = browser.get("/pwa/offline")
    assert offline.status_code == 200 and offline.mimetype == "text/html"
    assert offline.headers["Cache-Control"] == "public, no-cache"
    for response in (worker, offline):
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert "default-src 'self'" in response.headers["Content-Security-Policy"]
        assert "Set-Cookie" not in response.headers
    html = offline.get_data(as_text=True)
    assert '<title>Kabagun VPN</title>' in html and '<h1>Kabagun VPN</h1>' in html
    assert '<meta name="color-scheme" content="light dark">' in html
    assert '<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f5f7fb">' in html
    assert '<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#101624">' in html
    assert '<link rel="stylesheet" href="/static/cabinet-admin-auth.css">' in html
    theme = browser.get("/static/cabinet-admin-auth.css")
    assert theme.status_code == 200 and theme.mimetype == "text/css"
    assert 'href="/dashboard"' in html
    assert "The panel is offline" in html
    assert "<script" not in html and "<form" not in html and "csrf_token" not in html


def test_signed_out_pages_discover_pwa_and_dashboard_requires_authentication():
    browser = app.test_client()
    response = browser.get("/dashboard")
    assert response.status_code == 302 and response.location == "/login"
    login = browser.get(response.location)
    assert "no-store" in login.headers["Cache-Control"]
    html = login.get_data(as_text=True)
    assert '<link rel="manifest" href="/manifest.webmanifest">' in html
    assert 'data-pwa-worker="/service-worker.js"' in html
    assert '<meta name="application-name" content="Kabagun VPN">' in html
    assert '<meta name="apple-mobile-web-app-title" content="Kabagun VPN">' in html
    assert "csrf_token" in html
    for path in ("/login", "/register", "/forgot"):
        page = DashboardHTML(browser.get(path).get_data(as_text=True))
        notice, = page.with_class("pwa-install-notice")
        assert any("data-pwa-ios-tip" in node["attrs"] for node in page.within(notice))
        control, = page.with_class("pwa-install")
        assert any(node["attrs"].get("href") == "/pwa/install" for node in page.within(control))


@pytest.mark.parametrize("language", ["en", "ru"])
def test_dashboard_and_creation_mobile_notice_links_to_install_guide(language):
    headers = {"Accept-Language": language}
    with app.test_request_context("/dashboard", headers=headers):
        html = render_page("base.html", "ui_devices")
    document = DashboardHTML(html)
    notice, = document.with_class("pwa-install-notice")
    assert "hidden" in notice["attrs"]
    assert notice["attrs"]["aria-labelledby"] == "pwa-install-heading"
    dismiss, = [node for node in document.within(notice) if "data-pwa-dismiss" in node["attrs"]]
    assert dismiss["text"] == t("pwa_later", language)
    link, = document.with_class("pwa-notice-guide")
    assert link["tag"] == "a" and link["attrs"]["href"] == "/pwa/install"
    assert link["text"] == t("pwa_install_guide_link", language)
    with app.test_request_context("/add", headers=headers):
        assert "data-pwa-notice" in render_page("base.html", "ui_devices")
        assert "data-pwa-notice" in render_page("base.html", "ui_devices", selected_client="happ")
    with app.test_request_context("/traffic", headers=headers):
        assert "data-pwa-notice" in render_page("base.html", "ui_devices")


def test_desktop_install_control_starts_hidden_and_mobile_menu_keeps_guide():
    with app.test_request_context("/dashboard", headers={"Accept-Language": "ru"}):
        page = render_page("base.html", "ui_devices")
    sidebar = page.split('<aside class="sidebar"', 1)[1].split("</aside>", 1)[0]
    install = sidebar.split('data-pwa-install hidden>', 1)[1].split("</div>", 1)[0]
    assert 'href="/pwa/install" data-pwa-fallback' in install and t("pwa_install_action", "ru") in install
    assert "data-pwa-prompt hidden" in install
    assert "pwa-manual" not in page and "/help/install" not in sidebar
    assert "Ctrl+D" not in page and "⌘D" not in page


def test_public_install_guide_is_available_without_member_navigation(runtime):
    for client in (app.test_client(), browser("pending")):
        response = client.get("/pwa/install?platform=ios")
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert "pwa-guide-ios-home.png" in html and "public-install-layout" in html
        assert 'href="/login"' in html and 'data-pwa-notice' not in html
        assert 'id="navigation"' not in html


@pytest.mark.parametrize("language", ["en", "ru"])
@pytest.mark.parametrize("platform,actions", [
    ("ios", ("share", "home", "add")),
    ("android", ("menu", "shortcut", "install", "confirm")),
])
def test_guide_has_localized_visual_steps_and_platform_links_without_javascript(
    runtime, language, platform, actions,
):
    client = browser()
    response = client.get(f"/pwa/install?platform={platform}", headers={"Accept-Language": language})
    assert response.status_code == 200
    assert {"private", "no-store"} <= set(response.headers["Cache-Control"].split(", "))
    page = response.get_data(as_text=True)
    document = DashboardHTML(page)
    guide, = document.with_class("pwa-guide")
    heading, = [node for node in document.within(guide) if node["tag"] == "h1"]
    assert heading["text"] == t("pwa_install_title", language)
    nav, = document.with_class("pwa-platforms")
    assert nav["attrs"]["aria-label"] == t("pwa_install_platforms", language)
    links = [node for node in document.within(nav) if node["tag"] == "a"]
    for link, option in zip(links, ("ios", "android"), strict=True):
        assert link["attrs"]["href"] == f"/pwa/install?platform={option}"
        assert link["text"] == t(f"pwa_platform_{option}", language)
        assert link["attrs"].get("aria-current") == ("page" if option == platform else None)
    steps, = document.with_class("pwa-guide-steps")
    assert steps["tag"] == "ol"
    cards = document.with_class("pwa-guide-step")
    for card, action in zip(cards, actions, strict=True):
        assert card["tag"] == "li" and card in document.within(steps)
        title, = [node for node in document.within(card) if node["tag"] == "h3"]
        assert title["text"] == t(f"pwa_step_{platform}_{action}_title", language)
        assert t(f"pwa_step_{platform}_{action}_body", language) in card["text"]
        shot, = [node for node in document.within(card) if node["tag"] == "img"]
        assert shot["attrs"]["alt"] == t(f"pwa_step_{platform}_{action}_image", language)
        assert shot["attrs"]["src"] == f"/static/pwa-guide-{platform}-{action}.png?v=kabagun-1"
        image = client.get(shot["attrs"]["src"])
        assert image.status_code == 200 and image.mimetype == "image/png"
        assert image.data[:8] == b"\x89PNG\r\n\x1a\n" and image.data[12:16] == b"IHDR"
        assert struct.unpack(">II", image.data[16:24]) == (int(shot["attrs"]["width"]), int(shot["attrs"]["height"]))
    help_link, = [n for n in document.within(guide) if n["tag"] == "a" and n["attrs"].get("href", "").startswith("https://support.")]
    assert help_link["text"] == t("pwa_guide_apple" if platform == "ios" else "pwa_guide_google", language)
    assert not any(node["tag"] in {"button", "input"} for node in document.within(guide))
    assert 'href="/dashboard"' in page and 'data-pwa-notice' not in page
    assert "Ctrl+D" not in page and "⌘D" not in page


@pytest.mark.parametrize("headers,platform", [
    ({}, None),
    ({"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X)"}, "ios"),
    ({"User-Agent": "Mozilla/5.0 (Linux; Android 16)"}, "android"),
    ({"Sec-CH-UA-Platform": '"Android"'}, "android"),
    ({"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Version/26.0 Mobile/15E148 Safari/605.1.15"}, "ios"),
    ({"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Version/26.0 Safari/605.1.15"}, None),
])
def test_unrecognized_or_desktop_style_agents_can_choose_device(runtime, headers, platform):
    client = browser()
    auto = DashboardHTML(client.get("/pwa/install", headers=headers).get_data(as_text=True))
    nav, = auto.with_class("pwa-platforms")
    current = [node["attrs"]["href"] for node in auto.within(nav) if "aria-current" in node["attrs"]]
    assert current == ([] if platform is None else [f"/pwa/install?platform={platform}"])
    chosen = client.get("/pwa/install?platform=ios", headers=headers).get_data(as_text=True)
    assert "/static/pwa-guide-ios-share.png" in chosen
    invalid = client.get("/pwa/install", headers=headers, query_string={"platform": "<unsafe>"})
    body = invalid.get_data(as_text=True)
    assert invalid.status_code == 200 and "<unsafe>" not in body and "pwa-guide-image" not in body


def test_pc_and_legacy_desktop_url_offer_only_the_two_phone_guides(runtime):
    client = browser()
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/150.0.0.0"}
    for path in ("/pwa/install", "/pwa/install?platform=desktop"):
        response = client.get(path, headers=headers)
        assert response.status_code == 200
        document = DashboardHTML(response.get_data(as_text=True))
        nav, = document.with_class("pwa-platforms")
        links = [node for node in document.within(nav) if node["tag"] == "a"]
        assert [link["attrs"]["href"] for link in links] == [
            "/pwa/install?platform=ios", "/pwa/install?platform=android",
        ]
        assert not any("aria-current" in link["attrs"] for link in links)
        assert not document.with_class("pwa-guide-image")
        assert all(client.get(link["attrs"]["href"], headers=headers).status_code == 200 for link in links)


def test_service_worker_cache_safety_and_install_control():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required to exercise the browser scripts")
    runner = Path(__file__).with_name("pwa_runtime.cjs")
    completed = subprocess.run(
        [node, str(runner)], check=False, capture_output=True, text=True, timeout=10,
    )
    assert completed.returncode == 0, completed.stderr


def test_first_tour_is_claimed_once_per_account_even_when_paused(runtime):
    def post(user, action):
        return browser(user).post("/tour/state", data={"action": action, "csrf_token": "synthetic-csrf"})

    before = traffic.load_device_meta()
    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(lambda _: post("alice", "claim").json["start"], range(2)))
    assert sorted(claims) == [False, True]
    assert post("operator", "claim").json == {"start": True}
    assert post("pending", "claim").status_code == 403
    assert browser().post("/tour/state", data={"action": "skip"}).status_code == 400
    assert post("alice", "skip").status_code == 200
    assert post("alice", "claim").json == {"start": False}
    core.mutate_users(lambda u: u["alice"].update(paused=True, max_devices=0))
    assert post("alice", "complete").status_code == 200
    assert post("alice", "skip").status_code == 200
    assert core.load_users()["alice"]["cabinet_tour_v1"] == "complete"
    assert post("operator", "unknown").status_code == 400
    assert traffic.load_device_meta() == before and not runtime.calls


def test_tour_examples_are_read_only_and_work_at_quota(runtime):
    core.mutate_users(lambda u: u["alice"].update(max_devices=0, paused=True))
    client = browser()
    before = traffic.load_device_meta()
    for screen in ("choose", "happ-routing", "wireguard-routing", "happ-compare", "wireguard-compare",
                   "happ-name", "wireguard-name", "happ", "wireguard",
                   "happ-settings", "wireguard-settings", "catalog"):
        page = client.get("/tour/example", query_string={"screen": screen})
        assert page.status_code == 200
        doc = DashboardHTML(page.get_data(as_text=True))
        main, = doc.with_class("main-content")
        actions = [n["attrs"].get("action", "") for n in doc.within(main) if n["tag"] == "form"]
        assert not actions
        assert not any(n["attrs"].get("href", "").startswith(("happ://", "/device/", "/happ/sub/"))
                       for n in doc.within(main))
        if screen == "choose":
            choices = {n["attrs"]["data-tour-app"]: n["attrs"]["href"] for n in doc.within(main)
                       if "data-tour-app" in n["attrs"]}
            assert choices == {app: f"/tour/example?screen={app}-routing" for app in ("happ", "wireguard")}
            forward, = [n["attrs"]["href"] for n in doc.within(main) if "data-tour-forward" in n["attrs"]]
            assert forward == choices["happ"]
        if screen.endswith(("-routing", "-compare")):
            attrs = [n["attrs"] for n in doc.within(main)]
            kind, stage = screen.split("-")
            other = "wireguard" if kind == "happ" else "happ"
            assert any(a.get("data-example-client") == kind for a in attrs)
            assert any("data-route-switch" in a for a in attrs)
            assert [a["data-route-mode"] for a in attrs if "data-route-mode" in a] == ["smart", "all"]
            assert [a["data-route-flow"] for a in attrs if "data-route-flow" in a] == ["listed", "other"]
            assert bool(doc.with_class("happ-network-tip")) == (kind == "happ")
            forward, = [a["href"] for a in attrs if "data-tour-forward" in a]
            assert forward == f"/tour/example?screen={other}-{'name' if stage == 'compare' else 'compare'}"
            hotspot = doc.with_class("route-preview-hotspot")
            assert bool(hotspot) == (kind == "happ")
            if hotspot:
                assert all(term in hotspot[0]["text"] for term in ("Windows", "macOS", "WireGuard"))
            assert not any(a.get("src") == "/static/happ-hotspot-profiles.png" for a in attrs)
    assert client.get("/tour/example?screen=invalid").status_code == 404
    assert client.post("/tour/example", data={"csrf_token": "synthetic-csrf"}).status_code == 405
    assert traffic.load_device_meta() == before and not runtime.calls
