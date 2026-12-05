"""A device rename updates presentation while retaining the provisioned identity."""

import base64
import re
from concurrent.futures import ThreadPoolExecutor

import pytest
from werkzeug.datastructures import MultiDict

from wg_panel import app, core, happ_device_access, happ_peers, happ_pilot, traffic, wireguard
from wg_panel.i18n import t
from wg_panel.routes import devices as device_routes

CLASSIC = "u5-alice-phone"
PILOT = "u5-alice-pilot"
ROUTER = "u5-alice-router"
CHILDREN = {mode: f"happ-test-{mode}" for mode in happ_peers.CHILD_MODES}
CSRF = "synthetic-rename-csrf"


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    data = tmp_path / "data"
    clients = tmp_path / "wireguard" / "clients"
    clients.mkdir(parents=True)
    for module, key, value in (
        (core, "DATA_DIR", data), (core, "USERS_FILE", data / "users.json"),
        (traffic, "DEVICE_META_FILE", data / "devices.json"),
        (traffic, "TRAFFIC_FILE", data / "traffic.json"),
        (wireguard, "CLIENTS_DIR", clients), (wireguard, "WG_DIR", clients.parent),
    ):
        monkeypatch.setattr(module, key, str(value))
    for key in ("TESTING", "HAPP_PILOT_ENABLED", "HAPP_ROLLOUT_ENABLED"):
        monkeypatch.setitem(app.config, key, True)
    monkeypatch.setitem(app.config, "HAPP_PUBLIC_BASE_URL", "https://vpn.example.test")
    monkeypatch.setattr(device_routes, "qr_svg_b64", lambda _name: None)
    monkeypatch.setattr(happ_pilot, "qr_for_link", lambda _link: None)
    monkeypatch.setattr(wireguard, "_run_script",
                        lambda *_args, **_kwargs: pytest.fail("unexpected peer mutation"))
    monkeypatch.setattr(happ_peers, "mode_mapping", lambda _name: {"all": PILOT, **CHILDREN})
    core.save_users({name: {"approved": True, "role": role} for name, role in (
        ("alice", "user"), ("bob", "user"), ("operator", "admin"),
    )})
    devices = {
        CLASSIC: {"device": "phone"},
        PILOT: {"device": "pilot", "happ_pilot": True, "happ_subscription_nonce": "f" * 64},
        ROUTER: {"device": "router", "deletion_protected": True},
        **{name: {"device": mode, "happ_parent": PILOT, "happ_mode": mode}
           for mode, name in CHILDREN.items()},
    }
    for index, (name, device) in enumerate(devices.items(), 2):
        device.update(owner="alice", vpn_type="wireguard")
        key = base64.b64encode(bytes([index]) * 32).decode()
        server = base64.b64encode(bytes([100]) * 32).decode()
        (clients / f"{name}.conf").write_text(
            f"[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.{index}/32\n"
            "DNS = 1.1.1.1, 8.8.8.8\n\n[Peer]\n"
            f"PublicKey = {server}\nEndpoint = vpn.example.test:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n", encoding="utf-8",
        )
    traffic.save_device_meta(devices)
    return clients


def browser(username="alice"):
    client = app.test_client()
    with client.session_transaction() as session:
        session["_csrf_token"] = CSRF
        if username:
            session.update(user=username, account_id=core.load_users()[username]["account_id"],
                           session_version=1)
    return client


def editor(client, path):
    if "rename=1" not in path:
        path += ("&" if "?" in path else "?") + "section=settings"
    response = client.get(path)
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    revision = re.search(r'name="rename_revision" value="([0-9a-f]{64})"', body)
    assert revision, body
    return revision[1], body


def rename(client, name, revision, label, **fields):
    return client.post(f"/device/{name}/rename", data={
        "csrf_token": CSRF, "rename_revision": revision, "display_label": label, **fields,
    })


def test_owner_can_rename_classic_device_without_changing_config_or_name(runtime):
    client = browser()
    path = f"/device/{CLASSIC}"
    connect = client.get(path).get_data(as_text=True)
    assert 'data-device-rename' not in connect
    assert f'href="{path}?section=settings"' in connect
    revision, body = editor(client, path)
    assert f'action="{path}/rename"' in body
    assert 'for="device-rename-label"' in body
    assert 'name="display_label" value="phone"' in body
    assert 'maxlength="15"' in body
    before_config = (runtime / f"{CLASSIC}.conf").read_bytes()
    before_download = client.get(path + "/download")
    before = traffic.load_device_meta()

    response = rename(client, CLASSIC, revision, "  Телефон & <дом>  ")
    assert response.status_code == 303 and response.location == path
    before[CLASSIC]["display_label"] = "Телефон & <дом>"
    assert traffic.load_device_meta() == before
    assert wireguard.client_name("alice", "phone") == CLASSIC
    assert wireguard.create_device("alice", "phone") == (True, CLASSIC, "")
    assert (runtime / f"{CLASSIC}.conf").read_bytes() == before_config
    after_download = client.get(path + "/download")
    assert after_download.data == before_download.data
    assert (
        after_download.headers["Content-Disposition"] == before_download.headers["Content-Disposition"]
    )
    for owner, url in (("alice", path), ("alice", "/dashboard"), ("operator", "/admin/devices")):
        assert "Телефон &amp; &lt;дом&gt;" in browser(owner).get(url).get_data(as_text=True)


def test_happ_rename_keeps_peers_and_all_token_types_stable(runtime):
    user = core.load_users()["alice"]
    client = browser()
    path = f"/device/{PILOT}/happ?mode=all"
    revision, body = editor(client, path)
    assert 'name="mode" value="all"' in body
    token_functions = [happ_pilot.subscription_token, happ_device_access.device_access_token]
    if hasattr(happ_device_access, "account_login_token"):
        token_functions.append(happ_device_access.account_login_token)
    before_device = wireguard.get_device(PILOT)
    tokens = [make_token(before_device, user) for make_token in token_functions]
    subscription = f"/happ/sub/{PILOT}/{tokens[0]}/bundle"
    before_export = app.test_client().get(subscription)
    assert before_export.status_code == 200
    before_files = {path.name: path.read_bytes() for path in runtime.glob("*.conf")}
    before_meta = traffic.load_device_meta()

    response = rename(client, PILOT, revision, "Рабочий ноутбук", mode="all")
    assert response.status_code == 303 and response.location == path
    assert "Рабочий ноутбук" in client.get(path).get_data(as_text=True)
    before_meta[PILOT]["display_label"] = "Рабочий ноутбук"
    assert traffic.load_device_meta() == before_meta
    assert {path.name: path.read_bytes() for path in runtime.glob("*.conf")} == before_files
    after_device = wireguard.get_device(PILOT)
    assert [make_token(after_device, user) for make_token in token_functions] == tokens
    after_export = app.test_client().get(subscription)
    assert after_export.status_code == 200 and before_export.json == after_export.json
    assert after_export.headers["routing"] == before_export.headers["routing"]
    title = base64.b64decode(after_export.headers["profile-title"].removeprefix("base64:"))
    assert title.decode() == "Рабочий ноутбук · VPN"


def test_admin_can_rename_protected_router_and_restore_its_original_label(runtime):
    client = browser("operator")
    path = f"/device/{ROUTER}"
    revision, body = editor(client, path)
    assert "Deletion protected" in body
    before = traffic.load_device_meta()
    assert rename(client, ROUTER, revision, "Маршрутизатор").status_code == 303
    protected = wireguard.get_device(ROUTER)
    assert protected["deletion_protected"] and protected["device"] == "router"
    confirmation = client.get(path + "/delete/confirm").get_data(as_text=True)
    assert 'data-delete-exact-name="router"' in confirmation
    revision, body = editor(client, path)
    assert "Маршрутизатор" in body
    assert rename(client, ROUTER, revision, "router").status_code == 303
    assert traffic.load_device_meta() == before


def test_rename_checks_method_authentication_ownership_internal_status_and_csrf(runtime):
    client = browser()
    revision, _ = editor(client, f"/device/{CLASSIC}")
    path = f"/device/{CLASSIC}/rename"
    before = traffic.load_device_meta()
    assert client.get(path).status_code == 405
    missing_csrf = client.post(path, data={"rename_revision": revision, "display_label": "new"})
    assert missing_csrf.status_code == 400
    assert rename(client, CLASSIC, revision, "new", csrf_token="invalid").status_code == 400
    cross_origin = client.post(path, headers={"Origin": "https://elsewhere.example.test"}, data={
        "csrf_token": CSRF, "rename_revision": revision, "display_label": "new",
    })
    assert cross_origin.status_code == 400
    assert rename(browser(None), CLASSIC, revision, "new").location == "/login"
    assert rename(browser("bob"), CLASSIC, revision, "new").location == "/dashboard"
    for name in CHILDREN.values():
        assert rename(browser("operator"), name, revision, "new").location == "/dashboard"
    assert traffic.load_device_meta() == before


@pytest.mark.parametrize("label", ["", "   ", "x" * 16, "📱" * 8, "x\0y", "after\n", "x\t", "x\u202ey",
                                   "x\u2066y", "x\u2028y", "x\x85y"])
def test_invalid_labels_do_not_change_metadata_and_reopen_the_editor(runtime, label):
    client = browser()
    path = f"/device/{CLASSIC}"
    revision, _ = editor(client, path)
    before = traffic.load_device_meta()
    response = rename(client, CLASSIC, revision, label)
    assert response.status_code == 303 and response.location == path + "?rename=1"
    _, body = editor(client, response.location)
    assert 'data-device-rename open' in body
    assert t("device_rename_invalid", "en") in body
    assert traffic.load_device_meta() == before


def test_duplicate_form_labels_are_invalid(runtime):
    client = browser()
    path = f"/device/{CLASSIC}"
    revision, _ = editor(client, path)
    response = client.post(path + "/rename", data=MultiDict([
        ("csrf_token", CSRF), ("rename_revision", revision),
        ("display_label", "first"), ("display_label", "second"),
    ]))
    assert response.location == path + "?rename=1"
    assert "display_label" not in traffic.load_device_meta()[CLASSIC]


def test_rename_rejects_another_active_label_in_same_account(runtime):
    client = browser()
    revision, _ = editor(client, f"/device/{CLASSIC}")
    response = rename(client, CLASSIC, revision, "PILOT")
    assert response.location.endswith("?rename=1")
    assert t("device_name_taken", "en") in client.get(response.location).get_data(as_text=True)
    assert "display_label" not in traffic.load_device_meta()[CLASSIC]


def test_label_save_failure_leaves_existing_metadata_intact(runtime, monkeypatch):
    client = browser()
    path = f"/device/{CLASSIC}"
    revision, _ = editor(client, path)
    before = traffic.load_device_meta()

    def fail_write(_path, _data):
        raise OSError("synthetic write failure")

    monkeypatch.setattr(traffic, "write_json_private", fail_write)
    response = rename(client, CLASSIC, revision, "new")
    assert response.status_code == 303 and response.location == path + "?rename=1"
    _, body = editor(client, response.location)
    assert t("device_rename_failed", "en") in body
    assert traffic.load_device_meta() == before


@pytest.mark.parametrize("state", ["paused", "pause_pending", "revoking", "revoked", "provisioning",
                                  "happ_transport_deleting", "happ_transport_provisioning"])
def test_admin_cannot_rename_during_owner_or_device_lifecycle_transitions(runtime, state):
    client = browser("operator")
    name = PILOT if state.startswith("happ_") else CLASSIC
    path = f"/device/{name}" + ("/happ?mode=all" if name == PILOT else "")
    revision, _ = editor(client, path)
    if state in {"paused", "pause_pending", "revoking"}:
        core.mutate_users(lambda users: users["alice"].update({state: True}))
        separator = "&" if "?" in path else "?"
        assert 'data-device-rename' not in client.get(path + separator + "section=settings").get_data(as_text=True)
    else:
        traffic.mutate_device_meta(lambda records: records[name].update({state: True}))
    before = traffic.load_device_meta()
    assert rename(client, name, revision, "new").location == "/dashboard"
    assert traffic.load_device_meta() == before


def test_old_forms_cannot_overwrite_a_newer_name_or_rename_a_recreated_device(runtime):
    client = browser()
    path = f"/device/{CLASSIC}"
    original, _ = editor(client, path)
    assert rename(client, CLASSIC, original, "updated").location == path
    response = rename(client, CLASSIC, original, "stale")
    assert response.location == path + "?rename=1"
    current, body = editor(client, response.location)
    assert t("device_rename_stale", "en") in body
    config_path = runtime / f"{CLASSIC}.conf"
    old_config = runtime / "old.conf.backup"
    config_path.rename(old_config)
    config_path.write_bytes(old_config.read_bytes())
    assert rename(client, CLASSIC, current, "stale").location == path + "?rename=1"
    assert traffic.load_device_meta()[CLASSIC]["display_label"] == "updated"


def test_concurrent_requests_from_the_same_label_only_save_one_change(runtime):
    clients = (browser(), browser())
    path = f"/device/{CLASSIC}"
    revision, _ = editor(clients[0], path)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(rename, clients[0], CLASSIC, revision, "first")
        second = executor.submit(rename, clients[1], CLASSIC, revision, "second")
    locations = (first.result().location, second.result().location)
    assert sorted(locations) == [path, path + "?rename=1"]
    assert traffic.load_device_meta()[CLASSIC]["display_label"] == (
        "first" if locations[0] == path else "second"
    )
