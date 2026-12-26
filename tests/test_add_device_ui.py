"""Two-step connection selection keeps Classic intact and respects Happ availability."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

import pytest
from flask import session
from test_dashboard import DashboardHTML
from werkzeug.datastructures import MultiDict

from wg_panel import account_policy, app, core, happ_pilot, traffic, wireguard
from wg_panel.i18n import t
from wg_panel.routes import devices as routes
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
        "alice": {"role": "user", "approved": True, "max_devices": 3, "session_version": 1},
        "pending": {"role": "user", "approved": False, "session_version": 1},
    })
    state = SimpleNamespace(eligible={core.load_users()["operator"]["account_id"]},
                            public=False, calls=[], clients=clients,
                            actual_create=happ_pilot.create_pilot_device,
                            actual_available=happ_pilot.available_for_user,
                            actual_public=happ_pilot.public_enabled)
    monkeypatch.setattr(happ_pilot, "available_for_user",
                        lambda user: user.get("account_id") in state.eligible, raising=False)
    monkeypatch.setattr(happ_pilot, "public_enabled", lambda: state.public, raising=False)
    monkeypatch.setattr(routes, "qr_svg_b64", lambda _name: None)
    monkeypatch.setattr(routes, "send_telegram", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(routes, "create_device", lambda owner, name:
                        state.calls.append(("wireguard", owner, name)) or (True, "created-classic", ""))
    monkeypatch.setattr(happ_pilot, "create_pilot_device", lambda owner, name:
                        state.calls.append(("happ", owner, name)) or (True, "created-happ", ""))
    metadata = {}
    for name, label, owner, extra in (
        ("alice-classic", "classic", "alice", {}),
        ("alice-happ", "happ", "alice", {"happ_pilot": True}),
        ("alice-transport", "transport", "alice", {"happ_transport_internal": True}),
    ):
        (clients / f"{name}.conf").write_text(
            "[Interface]\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1, 8.8.8.8\n", encoding="utf-8",
        )
        metadata[name] = {"owner": owner, "device": label, "vpn_type": "wireguard", **extra}
    traffic.save_device_meta(metadata)
    account_policy.save_account_policies({})
    return state


def browser(username="alice"):
    client = app.test_client()
    if username:
        with client.session_transaction() as session:
            session.update(user=username, account_id=core.load_users()[username]["account_id"],
                           session_version=1, _csrf_token="synthetic-csrf")
    return client


def enable_member(runtime):
    runtime.public = True
    runtime.eligible.add(core.load_users()["alice"]["account_id"])


def picker_radios(nodes):
    return {
        node["attrs"]["value"]: node["attrs"] for node in nodes
        if node["tag"] == "input" and node["attrs"].get("name") == "client_app"
        and node["attrs"].get("type") == "radio"
    }


@pytest.mark.parametrize("available", [False, True])
@pytest.mark.parametrize("lang", ["en", "ru"])
def test_first_step_shows_only_available_accessible_choices_and_creates_nothing(runtime, available, lang):
    if available:
        enable_member(runtime)
    client = browser()
    before = traffic.load_device_meta()
    response = client.get("/add", headers={"Accept-Language": lang})
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert 'href="/static/connection-choice.css"' in body
    page = DashboardHTML(body)
    form, = page.with_class("vpn-picker")
    tips = page.with_class("happ-network-tip")
    assert len(tips) == int(available)
    if available:
        assert t("happ_network_reset", lang) in tips[0]["text"]
        assert t("happ_network_path", lang) in tips[0]["text"]
    workspace, = page.with_class("vpn-picker-workspace")
    assert t("picker_intro" if available else "picker_wireguard_only_intro", lang) in workspace["text"]
    assert form["tag"] == "form" and form["attrs"]["method"] == "get"
    assert form["attrs"]["action"] == "/add" and form["attrs"]["autocomplete"] == "off"
    assert "picker_" not in form["text"]
    fieldset, = [node for node in page.within(form) if node["tag"] == "fieldset"]
    legend, = [node for node in page.within(fieldset) if node["tag"] == "legend"]
    assert legend["text"] == t("happ_client_choice", lang)
    radios = picker_radios(page.within(fieldset))
    assert set(radios) == ({"wireguard", "happ"} if available else {"wireguard"})
    assert all("checked" not in attrs for attrs in radios.values())
    continuations = {node["attrs"]["data-continue"]: node["text"]
                     for node in page.within(form) if "data-continue" in node["attrs"]}
    assert set(continuations) == set(radios)
    for method, attrs in radios.items():
        label, = [node for node in page.within(fieldset) if node["tag"] == "label"
                  and node["attrs"].get("for") == attrs["id"]]
        identified = {node["attrs"]["id"]: node["text"] for node in page.within(label)
                      if "id" in node["attrs"]}
        assert [identified[key] for key in attrs["aria-labelledby"].split()] == [
            "Happ" if method == "happ" else "WireGuard", t(f"picker_{method}_outcome", lang),
        ]
        detail, = [node for node in page.within(fieldset)
                   if node["attrs"].get("id") == attrs["aria-controls"]]
        assert detail["tag"] == "section"
        assert attrs["aria-controls"] == "routing-preview"
        assert page.nodes.index(detail) < page.nodes.index(page.with_class("vpn-picker-submit")[0])
        assert detail["attrs"]["data-wireguard-description"] == t("picker_wireguard_detail", lang)
        assert "data-example-client" not in detail["attrs"]
        title, = [node for node in page.within(detail) if "data-route-title" in node["attrs"]]
        assert title["text"] == ("Интернет без VPN" if lang == "ru" else "Internet without VPN")
        assert detail["ancestors"][-1] is fieldset
        assert page.nodes.index(detail) > page.nodes.index(label)
        assert t(f"picker_{method}_detail", lang) not in label["text"]
        assert continuations[method] == t(f"picker_{method}_continue", lang)
        assert "required" in attrs
        step_two = client.get(form["attrs"]["action"], query_string={"client_app": method})
        assert step_two.status_code == 200
        assert f'<input type="hidden" name="client_app" value="{method}">' in step_two.get_data(as_text=True)
    button, = page.with_class("vpn-picker-submit")
    assert button["attrs"]["type"] == "submit" and button in page.within(form)
    idle, = page.with_class("vpn-picker-placeholder")
    assert idle["attrs"]["type"] == "button" and "disabled" in idle["attrs"]
    guides = page.with_class("happ-modes-guide")
    assert len(guides) == int(available)
    if guides:
        assert guides[0] in page.within(form)
        assert page.nodes.index(guides[0]) > page.nodes.index(button)
        route_modes = [node["attrs"] for node in page.within(form) if "data-route-mode" in node["attrs"]]
        assert [attrs["data-route-mode"] for attrs in route_modes] == ["smart", "all"]
        assert [attrs["aria-pressed"] for attrs in route_modes] == ["true", "false"]
        map_node, = page.with_class("route-preview-map")
        cells = [node for node in page.within(map_node) if node["ancestors"][-1] is map_node]
        assert [node["attrs"]["class"] for node in cells] == [
            "route-preview-sources", "route-preview-connector", "route-preview-destinations",
        ]
        viewport = cells[1]
        assert "data-route-viewport" in viewport["attrs"]
        drawing, = page.with_class("route-preview-lines")
        assert drawing["ancestors"][-1] is viewport
        assert drawing["attrs"]["preserveaspectratio"] == "none"
        assert [node["attrs"]["data-route-source"] for node in page.within(cells[0])
                if "data-route-source" in node["attrs"]] == ["listed", "other"]
        assert [node["attrs"]["data-route-flow"] for node in page.within(drawing)
                if "data-route-flow" in node["attrs"]] == ["listed", "other"]
    assert not page.with_class("vpn-download-panel")
    if not available:
        assert "Happ" not in form["text"]
    assert not {"device", "csrf_token"} & {node["attrs"].get("name") for node in page.within(form)}
    fresh = DashboardHTML(client.get("/add?", headers={"Accept-Language": lang}).get_data(as_text=True))
    assert all("checked" not in attrs for attrs in picker_radios(fresh.nodes).values())
    assert not fresh.with_class("vpn-name-workspace")
    assert traffic.load_device_meta() == before
    assert not runtime.calls


@pytest.mark.parametrize("client_app", ["wireguard", "happ"])
@pytest.mark.parametrize("lang", ["en", "ru"])
def test_second_step_preserves_selected_method_with_versioned_post_form(runtime, client_app, lang):
    enable_member(runtime)
    response = browser().get("/add?client_app=" + client_app, headers={"Accept-Language": lang})
    assert response.status_code == 200
    page = DashboardHTML(response.get_data(as_text=True))
    form, = [node for node in page.nodes if node["tag"] == "form"
             and node["attrs"].get("action") == "/add"]
    assert form["attrs"]["method"] == "post"
    assert "data-create-device" in form["attrs"]
    assert form["attrs"]["data-pending-label"] == t("picker_creating_device", lang)
    assert "picker_" not in form["text"]
    fields = {node["attrs"].get("name"): node["attrs"] for node in page.within(form)
              if node["tag"] == "input"}
    assert fields["client_app"]["type"] == "hidden" and fields["client_app"]["value"] == client_app
    assert fields["csrf_token"]["value"] == "synthetic-csrf"
    assert "required" in fields["device"]
    help_text, = [node for node in page.within(form)
                  if node["attrs"].get("id") == fields["device"]["aria-describedby"]]
    assert help_text["text"] == t("picker_name_hint", lang)
    assert all(token in help_text["text"] for token in ("a–z", "-", "_"))
    assert fields["device"]["placeholder"] == "my-phone"
    assert fields["device"]["title"] == t("picker_name_rule", lang)
    assert fields["device"]["maxlength"] == "15"
    button, = [node for node in page.within(form) if node["tag"] == "button"]
    assert button["text"] == t(f"picker_create_{client_app}", lang)
    assert "disabled" not in button["attrs"]
    status, = [node for node in page.nodes if "data-create-device-status" in node["attrs"]]
    assert status["attrs"]["role"] == "status" and status["text"] == ""
    assert status not in page.within(form)
    assert page.with_class("back-link")[0]["attrs"]["href"] == "/add"
    assert not runtime.calls


@pytest.mark.parametrize("route,client_app,owner", [
    ("/add", "wireguard", "alice"), ("/add", "happ", "alice"),
    ("/admin/happ-pilot", "happ", "operator"),
])
def test_creation_checks_name_length_before_provisioning(runtime, route, client_app, owner):
    enable_member(runtime)
    client = browser(owner)
    if route == "/admin/happ-pilot":
        page = DashboardHTML(client.get(route).get_data(as_text=True))
        field, = [node for node in page.nodes if node["attrs"].get("id") == "happ-device-name"]
        assert field["attrs"]["maxlength"] == "15"
    data = {"client_app": client_app, "csrf_token": "synthetic-csrf"}
    client.post(route, data={**data, "device": "a" * 16})
    assert runtime.calls == []
    client.post(route, data={**data, "device": "a" * 15})
    assert runtime.calls == [(client_app, owner, "a" * 15)]


def test_forged_happ_get_or_post_cannot_bypass_availability(runtime):
    client = browser()
    assert client.get("/add?client_app=happ").status_code == 403
    assert client.post("/add", data={"csrf_token": "synthetic-csrf", "device": "phone",
                                         "client_app": "happ"}).status_code == 403
    assert not runtime.calls


def test_existing_direct_post_still_uses_classic_creator_and_endpoint(runtime):
    response = browser().post("/add", data={"csrf_token": "synthetic-csrf", "device": "phone"})
    assert response.status_code == 302 and response.location.endswith("/device/created-classic")
    assert runtime.calls == [("wireguard", "alice", "phone")]


def test_eligible_member_can_post_happ_without_administrator_role(runtime):
    enable_member(runtime)
    response = browser().post("/add", data={"csrf_token": "synthetic-csrf", "device": "phone",
                                              "client_app": "happ"})
    assert response.status_code == 302 and response.location.endswith("/device/created-happ/happ")
    assert runtime.calls == [("happ", "alice", "phone")]


@pytest.mark.parametrize("client_app,label", [("wireguard", "WireGuard (WG)"), ("happ", "Happ")])
def test_new_device_notice_identifies_selected_client(runtime, monkeypatch, client_app, label):
    enable_member(runtime)
    notices = []
    monkeypatch.setattr(routes, "send_telegram", lambda text, **kw: notices.append((text, kw)))
    response = browser().post("/add", data={"csrf_token": "synthetic-csrf", "device": "phone",
                                            "client_app": client_app})
    assert response.status_code == 302
    assert len(notices) == 1
    assert f"🔗 Type: {label}\n" in notices[0][0]
    assert "🔌 Device: `phone`" in notices[0][0]
    assert notices[0][1] == {"silent": True}


@pytest.mark.parametrize("existing", ["classic", "happ"])
def test_existing_device_success_does_not_repeat_added_notice(runtime, monkeypatch, existing):
    notices = []
    monkeypatch.setattr(routes, "send_telegram", lambda *args, **kw: notices.append(args))
    monkeypatch.setattr(routes, "create_device", wireguard.create_device)
    before = traffic.load_device_meta()
    client = browser()
    for _ in range(2):
        response = client.post("/add", data={"csrf_token": "synthetic-csrf", "device": existing,
                                             "client_app": "wireguard"})
        assert response.status_code == 302
        assert response.location.endswith(f"/device/alice-{existing}")
    assert not notices
    assert traffic.load_device_meta() == before


def _use_real_classic_creation(runtime, monkeypatch):
    creates = []

    def provision(script, name, _timeout, *args):
        assert script == "add-client.sh"
        creates.append(name)
        (runtime.clients / f"{name}.conf").write_text(
            "[Interface]\nAddress = 10.0.0.8/32\nDNS = 1.1.1.1, 8.8.8.8\n", encoding="utf-8",
        )
        return True, ""

    monkeypatch.setattr(routes, "create_device", wireguard.create_device)
    monkeypatch.setattr(wireguard, "reconcile_safe_dns", lambda **kwargs: {})
    monkeypatch.setattr(wireguard, "_run_script", provision)
    return creates


def test_repeated_create_notifies_once_but_real_recreation_notifies_again(runtime, monkeypatch):
    creates = _use_real_classic_creation(runtime, monkeypatch)
    notices = []
    monkeypatch.setattr(routes, "send_telegram", lambda text, **kw: notices.append(text))
    client = browser()
    fields = {"csrf_token": "synthetic-csrf", "device": "phone", "client_app": "wireguard"}
    for _ in range(2):
        assert client.post("/add", data=fields).status_code == 302
    assert creates == ["u5-alice-phone"]
    assert len(notices) == 1
    # A genuinely removed identity may be created again with the same label.
    (runtime.clients / "u5-alice-phone.conf").unlink()
    traffic.remove_device_meta("u5-alice-phone")
    assert client.post("/add", data=fields).status_code == 302
    assert creates == ["u5-alice-phone", "u5-alice-phone"]
    assert len(notices) == 2


def test_simultaneous_classic_posts_create_and_notify_once(runtime, monkeypatch):
    creates = _use_real_classic_creation(runtime, monkeypatch)
    notices = []
    monkeypatch.setattr(routes, "send_telegram", lambda text, **kw: notices.append(text))
    clients = [browser(), browser()]
    start = Barrier(2)

    def submit(client):
        start.wait(timeout=5)
        return client.post("/add", data={"csrf_token": "synthetic-csrf", "device": "phone",
                                        "client_app": "wireguard"}).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(submit, clients))
    assert responses == [302, 302]
    assert creates == ["u5-alice-phone"]
    assert len(notices) == 1


def test_existing_label_is_scoped_to_owner_and_resolves_after_rename(runtime, monkeypatch):
    creates = _use_real_classic_creation(runtime, monkeypatch)
    traffic.mutate_device_meta(lambda items: items["alice-classic"].update(display_label="iPhone"))
    fields = {"csrf_token": "synthetic-csrf", "device": "iphone", "client_app": "wireguard"}
    response = browser().post("/add", data=fields)
    assert response.location.endswith("/device/alice-classic")
    assert not creates
    response = browser("operator").post("/add", data=fields)
    assert response.location.endswith("/device/u8-operator-iphone")
    assert creates == ["u8-operator-iphone"]


def test_happ_explains_actual_quota(runtime, monkeypatch):
    enable_member(runtime)
    monkeypatch.setattr(happ_pilot, "create_pilot_device", runtime.actual_create)
    monkeypatch.setattr(wireguard, "create_device", lambda *args, **kw: (False, "", "Device limit reached"))
    response = browser().post("/add", data={"csrf_token": "synthetic-csrf", "device": "new", "client_app": "happ"})
    assert t("flash_add_limit", "en").format(n=3) in response.get_data(as_text=True)


def test_simultaneous_happ_submits_open_one_profile(runtime, monkeypatch):
    enable_member(runtime)
    created = []
    def provision(owner, name):
        created.append(name)
        key = "u5-alice-" + name
        (runtime.clients / (key + ".conf")).touch()
        traffic.mutate_device_meta(lambda items: items.update({
            key: {"owner": owner, "device": name, "happ_pilot": True},
        }))
        return True, key, ""

    monkeypatch.setattr(happ_pilot, "create_pilot_device", provision)
    start = Barrier(2)
    def submit(client):
        start.wait(timeout=5)
        return client.post("/add", data={
            "csrf_token": "synthetic-csrf", "device": "iphone", "client_app": "happ",
        })

    clients = [browser(), browser()]
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(submit, clients))
    assert created == ["iphone"]
    assert all(r.status_code == 302 for r in responses)
    assert {r.location for r in responses} == {"/device/u5-alice-iphone/happ", "/device/u5-alice-iphone"}


def test_failed_creation_has_no_added_notice(runtime, monkeypatch):
    notices = []
    monkeypatch.setattr(routes, "send_telegram", lambda *args, **kw: notices.append(args))
    monkeypatch.setattr(routes, "create_device", lambda *args: (False, "", "Device limit reached"))
    assert browser().post("/add", data={"csrf_token": "synthetic-csrf", "device": "phone"}).status_code == 200
    assert not notices


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_ambiguous_or_unknown_method_selection_is_rejected(runtime, method):
    client = browser()
    if method == "GET":
        assert client.get("/add?client_app=wireguard&client_app=happ").status_code == 400
        assert client.get("/add?client_app=unknown").status_code == 400
    else:
        fields = MultiDict({"csrf_token": "synthetic-csrf", "device": "phone", "client_app": "wireguard"})
        fields.add("client_app", "happ")
        assert client.post("/add", data=fields).status_code == 400
        assert client.post("/add", data={"csrf_token": "synthetic-csrf", "device": "phone",
                                             "client_app": "unknown"}).status_code == 400
    assert not runtime.calls


def test_invalid_name_stays_on_selected_form_and_is_escaped(runtime):
    enable_member(runtime)
    response = browser().post("/add", data={"csrf_token": "synthetic-csrf", "client_app": "happ",
                                              "device": '<script>synthetic()</script>'})
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'name="client_app" value="happ"' in body
    assert '<script>synthetic()</script>' not in body and '&lt;script&gt;' in body
    assert not runtime.calls


@pytest.mark.family_archive
def test_family_account_can_choose_all_happ_modes_without_changing_dns_policy(runtime):
    enable_member(runtime)
    account_policy.save_account_policies({"alice": {"safe_internet_locked": True}})
    page = DashboardHTML(browser().get("/add", headers={"Accept-Language": "ru"}).get_data(as_text=True))
    detail = browser().get("/add?client_app=happ",headers={'Accept-Language':'ru'}).get_data(as_text=True)
    assert t("device_dns_family", "ru") in page.with_class("vpn-picker")[0]["text"]
    guide, = page.with_class("happ-modes-guide")
    assert t("picker_happ_detail", "ru") in guide["text"]
    for key in ("device_route_smart", "device_route_all"):
        assert t(key, "ru") in guide["text"]
    assert 'name="safe_internet"' not in detail
    assert account_policy.load_account_policies() == {'alice':{'safe_internet_locked':True}}


@pytest.mark.parametrize("available", [False, True])
def test_chooser_and_name_form_do_not_offer_installation_before_creation(runtime, available):
    if available:
        enable_member(runtime)
    client = browser()
    page = DashboardHTML(client.get("/add").get_data(as_text=True))
    pages = [page]
    for method in picker_radios(page.nodes):
        response = client.get("/add", query_string={"client_app": method})
        pages.append(DashboardHTML(response.get_data(as_text=True)))
    for document in pages:
        workspace, = document.with_class("vpn-create-workspace")
        for node in document.within(workspace):
            for attribute in ("href", "action", "formaction"):
                assert node["attrs"].get(attribute, "") in {"", "/add", "/dashboard"}


def test_owner_happ_dashboard_link_redirect_and_internal_children_are_private(runtime):
    enable_member(runtime)
    client = browser()
    body = client.get("/dashboard").get_data(as_text=True)
    assert body.count("Dev Settings") == 1
    assert 'href="/device/alice-happ/happ"' in body
    assert 'href="/device/alice-happ/happ/bundle/download"' in body
    assert 'href="/device/alice-transport' not in body
    response = client.get("/device/alice-happ")
    assert response.status_code == 302 and response.location.endswith("/device/alice-happ/happ")
    for owner in ("alice", "operator"):
        internal = browser(owner)
        assert internal.get("/device/alice-transport/download").status_code == 403
        assert internal.get("/device/alice-transport").status_code == 302
    foreign_admin = browser("operator").get("/device/alice-happ")
    assert foreign_admin.status_code == 302
    assert foreign_admin.location.endswith('/device/alice-happ/happ')


def test_closed_account_keeps_existing_happ_device_type_and_hides_only_creation_choice(runtime):
    client = browser()
    dashboard = DashboardHTML(client.get('/dashboard').get_data(as_text=True))
    assert len(dashboard.with_class("happ-network-tip")) == 1
    protocols = [node['text'] for node in dashboard.with_class('device-protocol')]
    assert protocols.count('Happ') == 1 and protocols.count('WireGuard') == 1
    links = {node['attrs'].get('href') for node in dashboard.nodes if node['tag']=='a'}
    assert '/device/alice-happ/happ' in links
    assert '/device/alice-happ/happ/bundle/download' in links
    assert '/device/alice-happ/download' not in links
    assert '/device/alice-transport' not in links
    picker = DashboardHTML(client.get('/add').get_data(as_text=True))
    assert set(picker_radios(picker.nodes)) == {"wireguard"}


@pytest.mark.parametrize("username", [None, "pending"])
def test_creation_steps_require_an_approved_session(runtime, username):
    client = browser(username)
    response = client.get("/add")
    assert response.status_code == (302 if username is None else 200)
    assert "vpn-picker" not in response.get_data(as_text=True)
    assert not runtime.calls


def test_real_rollout_api_controls_member_choice(runtime, monkeypatch):
    monkeypatch.setattr(happ_pilot, "available_for_user", runtime.actual_available)
    monkeypatch.setattr(happ_pilot, "public_enabled", runtime.actual_public)
    monkeypatch.setitem(app.config, "HAPP_ROLLOUT_ENABLED", False)
    client = browser()
    before = DashboardHTML(client.get("/add").get_data(as_text=True))
    assert set(picker_radios(before.nodes)) == {"wireguard"}
    assert client.get("/add?client_app=happ").status_code == 403
    monkeypatch.setitem(app.config, "HAPP_ROLLOUT_ENABLED", True)
    after = DashboardHTML(client.get("/add").get_data(as_text=True))
    assert set(picker_radios(after.nodes)) == {"wireguard", "happ"}
    assert client.get("/add?client_app=happ").status_code == 200


@pytest.mark.parametrize("section", ["connect", "modes", "settings"])
def test_member_happ_detail_has_owner_actions_without_admin_or_private_source_links(runtime, section):
    enable_member(runtime)
    with app.test_request_context(f"/device/alice-happ/happ?section={section}"):
        session.update(user="alice", account_id=core.load_users()["alice"]["account_id"],
                       session_version=1, _csrf_token="synthetic-csrf")
        page = render_page(
            "happ_device.html", "happ_title", lang="ru",
            device={"device": "phone", "owner": "alice", "safe_internet": False},
            wg_name="alice-happ", mode="custom",
            modes=[{"id": "custom", "title_key": "happ_mode_custom", "enabled": True}],
            proxy_rules=["domain:example.org"], rules_text="example.org", rules_revision="a" * 64,
            config_json='{"remarks":"synthetic"}', subscription_url="https://vpn.example.org/sub",
            import_url="happ://add/https://vpn.example.org/sub", qr=None, shared_rules=True,
            shared_rules_managed=True, shared_rules_status="current",
            shared_rules_checked="2026-11-13 12:00 UTC", shared_rules_updated="2026-11-13 11:55 UTC",
            shared_rules_revision="a" * 12,
            shared_rules_source_link="https://github.com/example-owner/private-repo/blob/main/routing-domains.txt",
            shared_rules_publication={"status": "error"},
        )
    assert 'class="back-link" href="/dashboard"' in page
    document = DashboardHTML(page)
    header, = document.with_class("device-heading")
    assert "HAPP" in header["text"] and t("happ_pilot_badge", "ru") not in header["text"]
    assert 'href="/admin/' not in page and 'action="/account/happ-rules"' not in page
    assert "private-repo" not in page
    for settings in document.with_class("happ-settings"):
        assert all(node["attrs"].get("href") != "/happ/requests" for node in document.within(settings))
    assert ('href="happ://add/https://vpn.example.org/sub"' in page) is (section == "connect")
    assert ("Сброс соединений при смене сети" in page) is (section == "connect")
    assert ("Happ → Настройки → Dev Settings" in page) is (section == "connect")
    assert ('action="/device/alice-happ/happ/rotate"' in page) is (section != "connect")
    assert ('href="/device/alice-happ/delete/confirm"' in page) is (section != "connect")
