from html.parser import HTMLParser

import pytest

from wg_panel import app, core, traffic, wireguard


class DashboardHTML(HTMLParser):
    """Keep ancestry and text so assertions exercise rendered link semantics."""

    def __init__(self, html):
        super().__init__()
        self.nodes = []
        self.stack = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        node = {"tag": tag, "attrs": dict(attrs), "ancestors": tuple(self.stack), "text": ""}
        self.nodes.append(node)
        if tag not in {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
                       "meta", "param", "source", "track", "wbr"}:
            self.stack.append(node)

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index]["tag"] == tag:
                del self.stack[index:]
                break

    def handle_data(self, data):
        for node in self.stack:
            node["text"] += data

    def with_class(self, name):
        return [node for node in self.nodes if name in node["attrs"].get("class", "").split()]

    def within(self, ancestor):
        return [node for node in self.nodes
                if any(parent is ancestor for parent in node["ancestors"])]


@pytest.fixture
def dashboard_account(monkeypatch, tmp_path):
    monkeypatch.setitem(app.config, "FAMILY_PROTECTION_ENABLED", False)
    data = tmp_path / "data"
    clients = tmp_path / "wireguard" / "clients"
    clients.mkdir(parents=True)
    for module, attribute, value in (
        (core, "DATA_DIR", data),
        (core, "USERS_FILE", data / "users.json"),
        (core, "DEVICE_META_FILE", data / "devices.json"),
        (traffic, "DEVICE_META_FILE", data / "devices.json"),
        (traffic, "CLIENTS_DIR", clients),
        (wireguard, "CLIENTS_DIR", clients),
    ):
        monkeypatch.setattr(module, attribute, str(value))
    app.config.update(TESTING=True)

    def create(username="alice", role="user", paused=False, max_devices=3, has_device=True):
        core.save_users({username: {
            "role": role, "approved": True, "max_devices": max_devices,
            "session_version": 1, "paused": paused,
        }})
        name = wireguard.client_name(username, "phone")
        config = "[Interface]\nPrivateKey = synthetic-key\nAddress = 10.0.0.2/32\n"
        if has_device:
            (clients / f"{name}.conf").write_text(config, encoding="utf-8")
            traffic.set_device_meta(name, username, "phone")
        browser = app.test_client()
        with browser.session_transaction() as session:
            session.update(
                user=username, account_id=core.load_users()[username]["account_id"],
                session_version=1, _csrf_token="test-csrf",
            )
        response = browser.get("/dashboard", headers={"Accept-Language": "ru"})
        assert response.status_code == 200
        return browser, DashboardHTML(response.get_data(as_text=True)), name, config

    return create


@pytest.mark.parametrize("paused", [False, True])
def test_device_card_is_one_main_link_with_independent_download(dashboard_account, paused):
    browser, document, name, config = dashboard_account(paused=paused)
    card, = document.with_class("device-card")
    main, = document.with_class("device-card-main")
    chevron, = document.with_class("dashboard-device-chevron")
    card_nodes = document.within(card)
    links = [node for node in card_nodes if node["tag"] == "a"]
    assert len(links) == 2
    assert main["tag"] == "a"
    assert main["attrs"]["href"] == f"/device/{name}"
    assert main["attrs"].get("role") is None
    assert main["attrs"].get("tabindex") is None
    assert main["attrs"].get("onclick") is None
    main_nodes = document.within(main)
    assert not [node for node in main_nodes if node["tag"] in {"a", "button", "input"}]
    assert any(node["tag"] == "h3" and node["text"] == "phone" for node in main_nodes)
    assert not [node for node in main_nodes if node["tag"] == "dl"]
    assert not document.with_class("device-action")
    assert any(node is chevron for node in main_nodes)
    assert chevron["attrs"]["aria-hidden"] == "true" and not chevron["text"]
    labels = {node["attrs"]["id"]: node for node in main_nodes if "id" in node["attrs"]}
    name_label, action_label = [labels[key] for key in main["attrs"]["aria-labelledby"].split()]
    assert name_label["tag"] == "h3" and name_label["text"] == "phone"
    assert action_label["attrs"]["class"] == "sr-only" and action_label["text"] == "Открыть устройство"

    download, = [node for node in links if node is not main]
    assert not any(node is download for node in main_nodes)
    assert download["attrs"]["href"] == f"/device/{name}/download"
    assert download["text"] == "Скачать профиль"
    labels = {node["attrs"]["id"]: node["text"] for node in card_nodes if "id" in node["attrs"]}
    assert [labels[key] for key in download["attrs"]["aria-labelledby"].split()] == [
        "Скачать профиль", "phone",
    ]
    attachment = browser.get(download["attrs"]["href"])
    assert attachment.status_code == 200
    assert attachment.mimetype == "application/octet-stream"
    assert attachment.headers["Content-Disposition"] == "attachment; filename=phone.conf"
    # Existing config rendering can append DNS; the saved config remains the payload.
    assert attachment.get_data(as_text=True).startswith(config)
    if paused:
        saved = DashboardHTML(browser.get(main["attrs"]["href"]).get_data(as_text=True))
        step, = saved.with_class("setup-step")
        assert not saved.with_class("device-app-download") and not saved.with_class("setup-number")
        assert any(node["attrs"].get("href") == download["attrs"]["href"] for node in saved.within(step))
        settings = DashboardHTML(browser.get(main["attrs"]["href"] + "?section=settings").get_data(as_text=True))
        assert not settings.with_class("device-rename")
        assert not any("data-delete-open" in node["attrs"] for node in settings.nodes)


@pytest.mark.parametrize("username,role", [("maintainer", "admin"), ("alice", "user")])
def test_dashboard_hides_retired_protection_for_all_roles(dashboard_account, username, role):
    _browser, document, _name, _config = dashboard_account(username=username, role=role)
    assert not document.with_class("protection-settings")
    assert not document.with_class("device-protection")
    assert not document.with_class("metric")
    protection_forms = [node for node in document.nodes
                        if node["attrs"].get("action") == "/account/safe-internet"]
    assert not protection_forms
    dns_links = [node for node in document.with_class("nav-link")
                 if node["attrs"].get("href") == "/admin/family-dns"]
    assert not dns_links


@pytest.mark.parametrize(("limit", "has_device", "count"), [
    (3, True, "1 / 3"), (-1, True, "1 / ∞"), (0, True, "1 / 0"),
    (0, False, "0 / 0"), (-1, False, "0 / ∞"), (3, False, "0 / 3"),
])
def test_dashboard_shows_quota_in_the_heading(dashboard_account, limit, has_device, count):
    _browser, document, _name, _config = dashboard_account(max_devices=limit, has_device=has_device)
    badge, = document.with_class("count-badge")
    title, = document.with_class("dashboard-title")
    heading, = [node for node in document.within(title) if node["tag"] == "h1"]
    assert badge["ancestors"][-1] is title and heading["ancestors"][-1] is title
    visual, description = document.within(badge)
    assert visual["attrs"]["aria-hidden"] == "true" and visual["text"] == count
    assert description["attrs"]["class"] == "sr-only"
    assert f"Добавлено устройств {int(has_device)}." in description["text"]
    assert badge["attrs"]["title"] in description["text"]
    assert not document.with_class("dashboard-guides")
    assert not document.with_class("dashboard-allowance")


@pytest.mark.parametrize("days, warn", [(0, True), (1, True), (10, True), (11, False),
                                       ("exempt", False), ("unknown", False)])
def test_dashboard_warns_only_when_a_device_is_near_cleanup(dashboard_account, monkeypatch, days, warn):
    from wg_panel.routes import devices
    monkeypatch.setattr(devices, "cleanup_estimates", lambda items, user: dict.fromkeys(items, days))
    _browser, document, _name, _config = dashboard_account()
    assert bool(document.with_class("device-expires-soon")) is warn
    assert bool(document.with_class("dashboard-cleanup-help")) is warn
    if warn:
        link, = document.with_class("device-expiry")
        assert link["attrs"]["href"] == "#cleanup-help"
        assert document.with_class("dashboard-cleanup-help")[0]["attrs"]["id"] == "cleanup-help"


@pytest.mark.parametrize("limit, expected", [(1, "Все места заняты"), (0, "равен нулю")])
def test_dashboard_reached_limit_explains_next_step(dashboard_account, limit, expected):
    _browser, document, _name, _config = dashboard_account(max_devices=limit)
    note, = document.with_class("limit-note")
    assert expected in note["text"]
