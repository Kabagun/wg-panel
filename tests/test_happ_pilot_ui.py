"""Private pilot UI keeps logical device types and backend-supplied previews distinct."""

import copy
import re
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from flask import session
from test_dashboard import DashboardHTML

from wg_panel import account_policy, app, core, happ_pilot, traffic, wireguard
from wg_panel.i18n import t
from wg_panel.routes import admin as admin_routes
from wg_panel.ui import render_page


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    data = tmp_path / "data"
    clients = tmp_path / "wireguard" / "clients"
    clients.mkdir(parents=True)
    for module, key, value in (
        (core, "DATA_DIR", data), (core, "USERS_FILE", data / "users.json"),
        (core, "DEVICE_META_FILE", data / "devices.json"),
        (traffic, "DEVICE_META_FILE", data / "devices.json"),
        (traffic, "CLIENTS_DIR", clients), (wireguard, "CLIENTS_DIR", clients),
        (wireguard, "WG_DIR", clients.parent),
    ):
        monkeypatch.setattr(module, key, str(value))
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "HAPP_PILOT_ENABLED", True)
    core.save_users({
        "operator": {"role": "admin", "approved": True, "max_devices": -1, "session_version": 1},
        "pilot-member": {"role": "user", "approved": True, "max_devices": 3, "session_version": 1},
        "regular-member": {"role": "user", "approved": True, "max_devices": 3, "session_version": 1},
    })
    identities = core.load_users()
    state = SimpleNamespace(eligible={identities[name]["account_id"] for name in ("operator", "pilot-member")})
    monkeypatch.setattr(happ_pilot, "available_for_user", lambda user: user.get("account_id") in state.eligible)
    monkeypatch.setattr(happ_pilot, "public_enabled", lambda: False)
    metadata = {}
    for name, label, extra in (
        ("pilot-classic", "classic", {}),
        ("pilot-happ", "phone", {"happ_pilot": True}),
        ("pilot-child", "internal-child", {"happ_transport_internal": True}),
    ):
        (clients / f"{name}.conf").write_text(
            "[Interface]\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1, 8.8.8.8\n", encoding="utf-8",
        )
        metadata[name] = {"owner": "pilot-member", "device": label, "vpn_type": "wireguard", **extra}
    traffic.save_device_meta(metadata)
    account_policy.save_account_policies({})
    state.metadata = metadata
    return state


def browser(username="pilot-member"):
    client = app.test_client()
    with client.session_transaction() as state:
        state.update(user=username, account_id=core.load_users()[username]["account_id"],
                     session_version=1, _csrf_token="synthetic-csrf")
    return client


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_noneligible_member_sees_only_classic_creation_without_pilot_advertising(runtime, lang):
    response = browser("regular-member").get("/add", headers={"Accept-Language": lang})
    body = response.get_data(as_text=True)
    page = DashboardHTML(body)
    assert response.status_code == 200
    picker, = page.with_class("vpn-picker")
    assert picker["attrs"]["method"] == "get" and picker["attrs"]["action"] == "/add"
    radio, = [node for node in page.within(picker) if node["attrs"].get("name") == "client_app"]
    assert radio["attrs"]["type"] == "radio" and radio["attrs"]["value"] == "wireguard"
    assert "checked" not in radio["attrs"] and "required" in radio["attrs"]
    assert "Happ" not in body and "happ.info" not in body
    assert "client_app=happ" not in body and 'aria-disabled="true"' not in body


@pytest.mark.parametrize("username", ["operator", "pilot-member"])
def test_eligible_accounts_choose_happ_through_normal_device_creation(runtime, username):
    body = browser(username).get("/add").get_data(as_text=True)
    page = DashboardHTML(body)
    picker, = page.with_class("vpn-picker")
    assert picker["attrs"]["method"] == "get" and picker["attrs"]["action"] == "/add"
    radios = {node["attrs"]["value"]: node["attrs"] for node in page.within(picker)
              if node["attrs"].get("name") == "client_app" and node["attrs"].get("type") == "radio"}
    assert set(radios) == {"wireguard", "happ"}
    assert all("checked" not in attrs and "required" in attrs for attrs in radios.values())
    assert not re.search(r'class="nav-link[^\"]*" href="/admin/happ-pilot"', body)


def test_admin_table_shapes_one_logical_row_and_downloads_by_connection_type(runtime, monkeypatch):
    all_rows = [(item["owner"], item["device"], name) for name, item in runtime.metadata.items()]
    monkeypatch.setattr(admin_routes, "get_all_devices", lambda: all_rows)
    monkeypatch.setattr(admin_routes, "get_device", lambda name: copy.deepcopy(runtime.metadata[name]))
    response = browser("operator").get("/admin/devices", headers={"Accept-Language": "ru"})
    assert response.status_code == 200
    page = DashboardHTML(response.get_data(as_text=True))
    rows = [node for node in page.nodes if node["tag"] == "tr" and "data-search-item" in node["attrs"]]
    assert len(rows) == 2
    assert any(node["tag"] == "th" and node["text"] == "Тип подключения" for node in page.nodes)
    typed = {}
    for row in rows:
        children = page.within(row)
        cell, = [node for node in children if node["tag"] == "td"
                 and node["attrs"].get("data-label") == "Тип подключения"]
        typed[cell["text"]] = [node["attrs"]["href"] for node in children if node["tag"] == "a"]
    assert 'WireGuard' in typed and 'Happ' in typed
    assert "/device/pilot-classic/download" in typed["WireGuard"]
    assert "/device/pilot-classic" in typed["WireGuard"]
    assert "/device/pilot-happ/happ" in typed["Happ"]
    assert "/device/pilot-happ/happ/bundle/download" in typed["Happ"]
    assert "/device/pilot-happ/download" not in typed["Happ"]
    assert "internal-child" not in response.get_data(as_text=True)


def test_dashboard_happ_type_and_bundle_do_not_become_wireguard_when_creation_is_closed(runtime):
    runtime.eligible.discard(core.load_users()["pilot-member"]["account_id"])
    page = DashboardHTML(browser().get("/dashboard").get_data(as_text=True))
    cards = page.with_class("device-card")
    assert len(cards) == 2
    happ, = [card for card in cards if card["attrs"]["data-search-item"] == "phone"]
    children = page.within(happ)
    protocol, = [node for node in children if "device-protocol" in node["attrs"].get("class", "").split()]
    assert protocol["text"] == "Happ"
    hrefs = [node["attrs"]["href"] for node in children if node["tag"] == "a"]
    assert "/device/pilot-happ/happ" in hrefs
    assert "/device/pilot-happ/happ/bundle/download" in hrefs
    assert "/device/pilot-happ/download" not in hrefs


def render_detail(username="pilot-member", *, options=None, locked=False, lang="en",
                  query="", **overrides):
    context = {
        "device": {"device": "synthetic-phone", "safe_internet": locked}, "wg_name": "pilot-happ",
        "mode": "custom",
        "modes": [{"id": mode, "title_key": "happ_mode_" + mode.replace("-", "_"),
                "enabled": True} for mode in ("all", "custom", "by-ru-direct")],
        "rules_text": "example.org", "proxy_rules": ["domain:example.org"], "rules_revision": "a" * 64,
        "config_json": '{"remarks":"synthetic"}', "qr": None,
        "subscription_url": "https://vpn.example.org/sub/synthetic/bundle",
        "import_url": "happ://add/https://vpn.example.org/sub/synthetic/bundle",
        "shared_rules": True, "shared_rules_managed": True, "shared_rules_status": "current",
        "shared_rules_checked": "2026-11-13 12:00 UTC", "shared_rules_updated": "2026-11-13 11:55 UTC",
        "shared_rules_revision": "a" * 12, "shared_rules_publication": {"status": "updated"},
        "shared_rules_source_link": "https://github.com/example-owner/example-repo/blob/main/routing-domains.txt",
    }
    if options is not None:
        context.update(transport_options=options, transport="vless-reality")
    context.update(overrides)
    with app.test_request_context("/device/pilot-happ/happ" + query):
        session.update(user=username, account_id=core.load_users()[username]["account_id"],
                       session_version=1, _csrf_token="synthetic-csrf")
        return render_page("happ_device.html", "happ_title", lang=lang, **context)


@pytest.mark.parametrize("lang", ["en", "ru"])
@pytest.mark.parametrize("query,active", [
    ("", "connect"), ("?mode=custom", "connect"), ("?section=unknown", "connect"),
    ("?section=modes", "settings"), ("?mode=custom&preview=1", "settings"),
    ("?section=settings", "settings"), ("?rename=1", "settings"),
    ("?platform=windows", "connect"), ("?section=settings&platform=ios", "settings"),
])
def test_device_sections_are_accessible_links_with_one_current_page(runtime, lang, query, active):
    body = render_detail(query=query, lang=lang)
    page = DashboardHTML(body)
    nav, = page.with_class("device-tabs")
    assert nav["tag"] == "nav" and nav["attrs"]["aria-label"] == t("device_sections", lang)
    tabs = [node for node in page.within(nav) if node["tag"] == "a"]
    for tab, name in zip(tabs, ("connect", "settings"), strict=True):
        url = urlsplit(tab["attrs"]["href"])
        assert url.path == "/device/pilot-happ/happ"
        expected = {key: values for key, values in parse_qs(query.removeprefix("?")).items()
                    if key in {"mode", "platform"}}
        if name == "settings":
            expected["section"] = ["settings"]
        assert parse_qs(url.query) == expected
        assert "data-device-tab" in tab["attrs"]
        assert tab["text"] == t(f"device_tab_{name}", lang)
        assert tab["attrs"].get("aria-current") == ("page" if active == name else None)
    assert bool(page.with_class("device-setup-panel")) is (active == "connect")
    assert not page.with_class("phone-setup-guide")
    assert not page.with_class("happ-modes-guide")
    assert bool(page.with_class("happ-settings")) is (active == "settings")
    assert 'class="back-link" href="/dashboard"' in body
    assert "HAPP · " + t("happ_pilot_badge", lang) in body
    assert 'href="/admin/' not in body
    assert not any(node["attrs"].get("name") in {"transport", "ping", "interval", "update_interval"}
                   for node in page.nodes)


def test_legacy_detail_does_not_advertise_unconfigured_transports(runtime):
    body = render_detail(query="?section=settings")
    assert 'name="transport"' not in body
    assert not DashboardHTML(body).with_class("happ-technical-details")
    assert "VLESS" not in body and "Hysteria2" not in body


@pytest.mark.parametrize("account_link_enabled", [False, True])
def test_detail_offers_native_download_copy_and_inline_qr(runtime, account_link_enabled):
    qr_data = "data:image/svg+xml;base64,c3ludGhldGlj"
    body = render_detail(query="?platform=windows", qr=qr_data, account_link_enabled=account_link_enabled)
    assert 'href="/static/happ-device.css"' in body
    page = DashboardHTML(body)
    connect, = page.with_class("device-setup-panel")
    qr, = page.with_class("device-scan")
    options = page.within(connect)
    installer, profile = page.with_class("setup-step")
    downloads, = [node for node in page.within(installer) if "data-platform-downloads" in node["attrs"]]
    x64, arm64 = [node for node in page.within(downloads) if "data-happ-installer" in node["attrs"]]
    for node, arch in ((x64, "x64"), (arm64, "arm64")):
        assert node["attrs"]["data-happ-installer"] == arch
        assert node["attrs"]["href"].endswith(f"/setup-Happ.{arch}.exe")
    assert 'src="/static/happ-installer.js" data-release="/help/install/happ-release.json"' in body
    app_link, = [node for node in options if node["attrs"].get("href", "").startswith("happ://add/")]
    copy_link, = [node for node in options
                  if node["attrs"].get("data-copy-target") == "happ-subscription-url"]
    private_url, = [node for node in options if node["attrs"].get("id") == "happ-subscription-url"]
    bundle, = [node for node in options if node["attrs"].get("href") == "/device/pilot-happ/happ/bundle/download"]
    assert page.nodes.index(installer) < page.nodes.index(profile)
    assert app_link["text"] == t("happ_open_app", "en")
    assert copy_link["attrs"]["data-copy-success"] == t("happ_subscription_copied", "en")
    assert not any(parent["tag"] == "details"
                   for node in (app_link, copy_link, bundle) for parent in node["ancestors"])
    assert "hidden" in private_url["attrs"] and private_url["text"] == "https://vpn.example.org/sub/synthetic/bundle"
    assert page.nodes.index(app_link) < page.nodes.index(copy_link) < page.nodes.index(qr)
    assert qr["tag"] == "figure" and not any(p["tag"] == "details" for p in qr["ancestors"])
    img, = [node for node in page.within(qr) if node["tag"] == "img"]
    assert img["attrs"]["src"] == qr_data and img["attrs"]["alt"] == t("happ_qr_alt", "en")
    status, = [node for node in options if "data-copy-status" in node["attrs"]]
    assert status["attrs"]["role"] == "status" and status["attrs"]["aria-live"] == "polite"
    assert not any(node["attrs"].get("href", "").startswith("/help/install?") for node in options)
    privacy_key = "device_private_account" if account_link_enabled else "device_private_profile"
    assert t(privacy_key, "en") in connect["text"]


@pytest.mark.parametrize("query,preview", [("?section=modes", False), ("?mode=custom&preview=1", True)])
def test_settings_omit_mode_downloads_and_legacy_preview_still_works(runtime, query, preview):
    body = render_detail(query=query)
    page = DashboardHTML(body)
    settings, = page.with_class("happ-settings")
    links = [node["attrs"]["href"] for node in page.within(settings) if node["tag"] == "a"]
    assert not any(link.endswith("/download") or "preview=1" in link for link in links)
    assert "/happ/requests" not in links
    assert not page.with_class("happ-file-list")
    assert ('id="happ-config-block"' in body) is preview
    assert ('data-copy-target="happ-config-block"' in body) is preview
    assert any('/rotate' in node["attrs"].get("action", "") for node in page.nodes)
    assert "synthetic/bundle" not in body


def test_settings_has_protected_rotation_and_removal_without_connection_data(runtime):
    body = render_detail(query="?section=settings")
    page = DashboardHTML(body)
    settings, = page.with_class("happ-settings")
    rotation, = [node for node in page.within(settings) if node["tag"] == "form"
                 and node["attrs"]["action"].endswith("/rotate")]
    assert rotation["attrs"]["method"] == "post"
    assert rotation["attrs"]["action"] == "/device/pilot-happ/happ/rotate"
    rotation_fields = {node["attrs"]["name"]: node["attrs"]["value"]
                       for node in page.within(rotation) if node["tag"] == "input"}
    assert rotation_fields == {"csrf_token": "synthetic-csrf", "mode": "custom"}
    delete, = [node for node in page.within(settings) if "data-delete-open" in node["attrs"]]
    assert delete["attrs"]["href"] == "/device/pilot-happ/delete/confirm"
    assert "synthetic/bundle" not in body and 'id="happ-config-block"' not in body


def test_admin_shared_rules_status_and_manage_link_stay_visible_on_connect(runtime):
    body = render_detail(username="operator", shared_rules_status="delayed",
                         shared_rules_publication={"status": "error"})
    page = DashboardHTML(body)
    assert page.with_class("device-setup-panel") and not page.with_class("happ-tools")
    delayed, publication = page.with_class("happ-compact-status")
    assert t("happ_shared_delayed", "en") in delayed["text"]
    assert t("happ_admin_publication_error", "en") in publication["text"]
    for status in (delayed, publication):
        assert status["attrs"]["role"] == "status"
        assert not any(parent["tag"] == "details" for parent in status["ancestors"])
    manage, = [node for node in page.within(publication) if node["tag"] == "a"]
    assert manage["attrs"]["href"] == "/admin/happ-rules"


def test_settings_do_not_claim_a_server_selected_transport(runtime):
    inventory = [
        {"id": "wireguard", "title": "WireGuard baseline", "available": True},
        {"id": "vless-reality", "title": "VLESS Reality", "available": True},
        {"id": "hysteria2", "title": "Hysteria2", "available": True},
    ]
    body = render_detail(query="?section=settings", options=inventory)
    page = DashboardHTML(body)
    assert not page.with_class("happ-technical-details")
    assert t("happ_selected_transport", "en") not in body
    assert all(option["title"] not in body for option in inventory)
