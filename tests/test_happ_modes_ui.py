"""The app chooser explains Happ routing before a connection is created."""

import pytest
from flask import session
from test_dashboard import DashboardHTML

from wg_panel import account_policy, app, core, happ_pilot
from wg_panel.i18n import t
from wg_panel.ui import render_page


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    data = tmp_path / "data"
    monkeypatch.setattr(core, "DATA_DIR", str(data))
    monkeypatch.setattr(core, "USERS_FILE", str(data / "users.json"))
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "HAPP_PILOT_ENABLED", True)
    core.save_users({"pilot-member": {"role": "user", "approved": True, "session_version": 1}})
    identity = core.load_users()["pilot-member"]["account_id"]
    monkeypatch.setattr(happ_pilot, "available_for_user", lambda user: user.get("account_id") == identity)
    monkeypatch.setattr(happ_pilot, "public_enabled", lambda: False)
    account_policy.save_account_policies({})


def browser():
    client = app.test_client()
    with client.session_transaction() as state:
        state.update(user="pilot-member", session_version=1, _csrf_token="synthetic-csrf",
                     account_id=core.load_users()["pilot-member"]["account_id"])
    return client


def assert_three_readonly_routes(
    document, lang, *, title="device_modes_intro", transport_hint="device_profile_transport_hint",
):
    guide, = document.with_class("happ-modes-guide")
    children = document.within(guide)
    heading, = [node for node in children if node["tag"] == "h2"]
    assert heading["text"] == t(title, lang)
    assert heading["attrs"]["id"] == guide["attrs"]["aria-labelledby"]
    route_list, = document.with_class("happ-route-list")
    assert route_list["tag"] == "dl" and route_list in children
    assert all(parent["tag"] != "details" and "hidden" not in parent["attrs"] for parent in guide["ancestors"])
    hint, = document.with_class("happ-transport-hint")
    note, = document.with_class("happ-hotspot-note")
    assert hint in children and note in document.within(hint)
    assert t(transport_hint, lang) in hint["text"]
    assert note["text"].strip() == t("device_hotspot_hint", lang)
    assert document.nodes.index(hint) < document.nodes.index(route_list)
    rows = [node for node in document.within(route_list) if node["ancestors"][-1] is route_list]
    routes = [("all", "all"), ("custom", "smart"), ("by_ru_direct", "regional")]
    for row, (mode, route) in zip(rows, routes, strict=True):
        name, explanation = [node for node in document.within(row) if node["tag"] in {"dt", "dd"}]
        assert name["text"] == t("happ_mode_" + mode, lang)
        assert explanation["text"].strip() == t("device_route_" + route, lang)
    assert not any(node["tag"] in {"input", "select", "button", "a"} for node in children)
    return guide


@pytest.mark.parametrize("lang", ["en", "ru"])
@pytest.mark.parametrize("family", [False, True])
@pytest.mark.family_archive
def test_routing_choices_are_explained_before_naming_without_mode_submission(runtime, lang, family):
    if family:
        account_policy.save_account_policies({"pilot-member": {"safe_internet_locked": True}})
    client = browser()
    choice = DashboardHTML(client.get("/add", headers={"Accept-Language": lang}).get_data(as_text=True))
    guide = assert_three_readonly_routes(
        choice, lang, title="picker_happ_help_title", transport_hint="picker_happ_detail",
    )
    chooser, = choice.with_class("vpn-picker")
    assert guide in choice.within(chooser)
    assert (t("device_dns_family", lang) in chooser["text"]) is family
    response = client.get("/add?client_app=happ", headers={"Accept-Language": lang})
    assert response.status_code == 200
    page = DashboardHTML(response.get_data(as_text=True))
    assert not page.with_class("happ-modes-guide")
    form, = [node for node in page.nodes if node["tag"] == "form"
             and node["attrs"].get("action") == "/add"]
    fields = {node["attrs"].get("name"): node["attrs"] for node in page.within(form)
              if node["tag"] == "input"}
    assert fields["client_app"]["value"] == "happ"
    assert fields["csrf_token"]["value"] == "synthetic-csrf"
    assert "device" in fields and "mode" not in fields and "transport" not in fields
    # Let the user choose when to open the mobile keyboard.
    assert "autofocus" not in fields["device"]


def test_initial_happ_choice_has_one_guide_and_classic_form_has_no_happ_modes(runtime):
    choice = DashboardHTML(browser().get("/add").get_data(as_text=True))
    happ, = [node for node in choice.nodes if node["attrs"].get("id") == "vpn-picker-happ"]
    assert happ["attrs"]["type"] == "radio" and "checked" not in happ["attrs"]
    assert_three_readonly_routes(
        choice, "en", title="picker_happ_help_title", transport_hint="picker_happ_detail",
    )
    classic = DashboardHTML(browser().get("/add?client_app=wireguard").get_data(as_text=True))
    assert not classic.with_class("happ-modes-guide")
    assert any(node["attrs"].get("name") == "device" and "autofocus" in node["attrs"]
               for node in classic.nodes if node["tag"] == "input")


def test_modes_help_does_not_change_private_pilot_eligibility(runtime, monkeypatch):
    monkeypatch.setattr(happ_pilot, "available_for_user", lambda _user: False)
    client = browser()
    body = client.get("/add").get_data(as_text=True)
    assert "happ-modes-guide" not in body and "client_app=happ" not in body
    assert client.get("/add?client_app=happ").status_code == 403


@pytest.mark.parametrize("lang", ["en", "ru"])
@pytest.mark.parametrize("family", [False, True])
@pytest.mark.family_archive
def test_saved_modes_url_shows_settings_without_file_catalog(runtime, lang, family):
    with app.test_request_context("/device/synthetic-pilot/happ?section=modes"):
        session.update(user="pilot-member", session_version=1, _csrf_token="synthetic-csrf",
                       account_id=core.load_users()["pilot-member"]["account_id"])
        body = render_page(
            "happ_device.html", "happ_title", lang=lang, wg_name="synthetic-pilot",
            device={"device": "synthetic-phone", "safe_internet": family}, mode="custom",
            modes=[{"id": mode, "title_key": "happ_mode_" + mode.replace("-", "_"), "enabled": True}
                   for mode in ("all", "custom", "by-ru-direct")],
            transport="wireguard", transport_options=[
                {"id": "wireguard", "title": "WireGuard", "available": True}],
            proxy_rules=["domain:example.org"], rules_text="domain:example.org", rules_revision=0,
            config_json='{"remarks":"synthetic-private-config"}', qr=None,
            subscription_url="https://vpn.example.org/sub/synthetic/bundle",
            import_url="happ://add/https://vpn.example.org/sub/synthetic/bundle", shared_rules=False,
        )
    page = DashboardHTML(body)
    assert not page.with_class("happ-modes-guide")
    active, = [node for node in page.nodes
               if "data-device-tab" in node["attrs"] and node["attrs"].get("aria-current") == "page"]
    assert active["text"] == t("device_tab_settings", lang)
    assert not page.with_class("happ-file-list")
    assert not any(node["attrs"].get("id") == "profile-file" for node in page.nodes)
    assert not any(node["tag"] == "select" for node in page.nodes)
    assert not page.with_class("device-setup-panel")
    assert page.with_class("back-link")[0]["attrs"]["href"] == "/dashboard"
    ids = [node["attrs"]["id"] for node in page.nodes if "id" in node["attrs"]]
    assert len(ids) == len(set(ids))
    assert "synthetic-private-config" not in body
    assert "https://vpn.example.org/sub/synthetic/bundle" not in body
