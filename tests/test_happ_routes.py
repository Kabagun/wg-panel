"""Closed pilot acceptance with synthetic identities, keys and resolver state."""

import base64
import copy
import hashlib
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from flask import url_for
from test_dashboard import DashboardHTML
from werkzeug.datastructures import MultiDict

from wg_panel import (
    account_policy,
    app,
    core,
    happ_peers,
    happ_pilot,
    happ_shared_rules,
    infrastructure,
    security,
    traffic,
    wireguard,
)
from wg_panel.dns_enforcement import SafeDnsEnforcementError
from wg_panel.happ_config import MODES
from wg_panel.i18n import t
from wg_panel.routes import devices as device_routes
from wg_panel.routes import happ as happ_routes

ADMIN = "pilotadmin"
OTHER = "otheradmin"
PILOT = "u10-pilotadmin-pilot"
SECOND = "u10-pilotadmin-second"
FOREIGN = "u10-otheradmin-pilot"
CLASSIC = "u5-alice-phone"
ROUTER = "u10-pilotadmin-router"
PRIVATE = base64.b64encode(bytes(32)).decode()
PUBLIC = base64.b64encode(bytes([1]) * 32).decode()
PSK = base64.b64encode(bytes([2]) * 32).decode()
CSRF = "synthetic-csrf"


def config(address="10.0.0.2", private=PRIVATE, psk=PSK):
    return (
        f"[Interface]\nPrivateKey = {private}\nAddress = {address}/32\n"
        "DNS = 1.1.1.1, 8.8.8.8\n\n[Peer]\n"
        f"PublicKey = {PUBLIC}\nPresharedKey = {psk}\n"
        "Endpoint = vpn.example.test:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        "PersistentKeepalive = 25\n"
    )


def browser(username=ADMIN):
    client = app.test_client()
    if username:
        user = core.load_users()[username]
        with client.session_transaction() as session:
            session.update(user=username, account_id=user["account_id"], session_version=1,
                           _csrf_token=CSRF)
    return client


def subscription(name=PILOT, mode="custom", token=None):
    device = wireguard.get_device(name)
    if token is None:
        token = happ_pilot.subscription_token(device, core.load_users()[device["owner"]])
    with app.test_request_context():
        return url_for("happ_subscription", wg_name=name, token=token, mode=mode)


def rules_form(**changes):
    return {"csrf_token": CSRF, "wg_name": PILOT, "mode": "custom", "revision": "0",
            "rules": "Example.ORG\n192.0.2.12/24", **changes}


@pytest.fixture
def happ_usage_clock(monkeypatch):
    from wg_panel.routes import happ as routes

    class Clock(datetime):
        current = datetime(2026, 11, 15, 12, tzinfo=UTC)

        @classmethod
        def now(cls, tz=None):
            return cls.current.astimezone(tz) if tz else cls.current.replace(tzinfo=None)

    monkeypatch.setattr(routes, 'datetime', Clock)
    return Clock


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    data = tmp_path / "data"
    wg = tmp_path / "wireguard"
    clients = wg / "clients"
    clients.mkdir(parents=True)
    for module, attribute, value in (
        (core, "DATA_DIR", data), (core, "WG_DIR", wg), (core, "CLIENTS_DIR", clients),
        (core, "USERS_FILE", data / "users.json"),
        (core, "DEVICE_META_FILE", data / "device_meta.json"),
        (core, "TRAFFIC_FILE", data / "traffic.json"),
        (traffic, "DEVICE_META_FILE", data / "device_meta.json"),
        (traffic, "TRAFFIC_FILE", data / "traffic.json"), (traffic, "CLIENTS_DIR", clients),
        (wireguard, "CLIENTS_DIR", clients), (wireguard, "WG_DIR", wg),
    ):
        monkeypatch.setattr(module, attribute, str(value))
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "HAPP_PILOT_ENABLED", True)
    monkeypatch.setitem(app.config, "HAPP_ROLLOUT_ENABLED", False)
    monkeypatch.setitem(app.config, "HAPP_PUBLIC_BASE_URL", "https://vpn.example.test")
    monkeypatch.setattr(app, "secret_key", b"synthetic-happ-test-signing-key-32-bytes")
    monkeypatch.setattr(happ_pilot, "qr_for_link", lambda _link: None)
    monkeypatch.setattr(device_routes, "qr_svg_b64", lambda _name: None)
    monkeypatch.setattr(device_routes, "send_telegram", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(wireguard, "_run_script",
                        lambda *_args, **_kwargs: pytest.fail("unexpected peer mutation"))
    clock = [1000.0]
    monkeypatch.setattr(happ_routes, "public_rate_limiter",
                        security.WindowRateLimiter(clock=lambda: clock[0]))
    core.save_users({
        ADMIN: {"role": "admin", "approved": True, "max_devices": -1,
                "session_version": 1, "account_id": "a" * 64},
        OTHER: {"role": "admin", "approved": True, "max_devices": -1,
                "session_version": 1, "account_id": "b" * 64},
        "alice": {"role": "user", "approved": True, "max_devices": 3,
                  "session_version": 1, "account_id": "c" * 64},
    })
    metadata = {}
    for index, (name, owner, label, pilot) in enumerate((
        (PILOT, ADMIN, "pilot", True), (SECOND, ADMIN, "second", True),
        (FOREIGN, OTHER, "pilot", True), (CLASSIC, "alice", "phone", False),
        (ROUTER, ADMIN, "router", False),
    ), 2):
        (clients / f"{name}.conf").write_text(config(f"10.0.0.{index}"), encoding="utf-8", newline="\n")
        metadata[name] = {"owner": owner, "device": label, "vpn_type": "wireguard",
                          "safe_internet": False, "happ_pilot": pilot}
        if pilot:
            metadata[name]["happ_subscription_nonce"] = str(index) * 64
    metadata[ROUTER]["deletion_protected"] = True
    # Route tests exercise delivery and authorization. The transport module's
    # own tests cover durable provisioning, binding and rollback separately.
    mappings = {}
    for parent_index, parent in enumerate((PILOT, SECOND, FOREIGN)):
        mappings[parent] = {'all': parent}
        for mode_index, mode in enumerate(('custom', 'by-ru-direct')):
            child = f'{parent}-transport-{mode_index}'
            mappings[parent][mode] = child
            private = base64.b64encode(bytes([4 + parent_index * 2 + mode_index]) * 32).decode()
            psk = base64.b64encode(bytes([20 + parent_index * 2 + mode_index]) * 32).decode()
            (clients / f'{child}.conf').write_text(
                config(f'10.0.0.{100 + parent_index * 2 + mode_index}', private, psk), encoding='utf-8')
            metadata[child] = {'owner': metadata[parent]['owner'], 'device': mode,
                'vpn_type': 'wireguard', 'happ_pilot': True, 'happ_transport_internal': True,
                'happ_parent': parent, 'happ_mode': mode, 'safe_internet': False}
    monkeypatch.setattr(happ_peers, 'mode_mapping', lambda parent: dict(mappings[parent]))
    traffic.save_device_meta(metadata)
    account_policy.save_account_policies({})
    target = wg / "safe-dns-target"
    target.write_text("10.8.0.1:18004\n", encoding="ascii")
    return SimpleNamespace(data=data, wg=wg, clients=clients, target=target, clock=clock,
                           mappings=mappings)


def test_disabled_pilot_hides_entry_choice_and_all_exports(runtime, monkeypatch):
    (runtime.data / "happ_pilot.json").write_text('{"version":1,"enabled":true}')
    path = subscription()
    monkeypatch.setitem(app.config, "HAPP_PILOT_ENABLED", False)
    admin = browser()
    for url in ("/admin/happ-pilot", f"/device/{PILOT}/happ",
                f"/device/{PILOT}/happ/custom/download", path):
        assert admin.get(url).status_code == 404
    for url in ("/dashboard", "/add"):
        page = admin.get(url).get_data(as_text=True)
        assert 'href="/admin/happ-pilot"' not in page
        assert 'id="vpn-picker-happ"' not in page
    assert admin.post("/add", data={"csrf_token": CSRF, "device": "new",
                                          "client_app": "happ"}).status_code == 403
    assert admin.get(f"/device/{PILOT}/download").status_code == 200


@pytest.mark.parametrize("username", [None, "alice", OTHER])
def test_private_pilot_device_allows_approved_owner_or_managing_admin(runtime, username):
    client = browser(username)
    for url in (f"/device/{PILOT}/happ", f"/device/{PILOT}/happ/custom/download"):
        response = client.get(url)
        if username == OTHER:
            assert response.status_code == 200
            assert response.mimetype == ("application/json" if url.endswith("/download") else "text/html")
        else:
            assert response.status_code in {302, 404}
            assert response.mimetype != "application/json"
    if username != OTHER:
        assert client.get("/admin/happ-pilot").status_code == 302
    else:
        page = client.get("/admin/happ-pilot").get_data(as_text=True)
        assert f'href="/device/{FOREIGN}/happ"' in page
        assert f'href="/device/{PILOT}/happ"' not in page


@pytest.mark.parametrize("mode", MODES)
def test_ordinary_public_subscription_exports_public_dns_and_hourly_import_headers(runtime, mode):
    response = browser(None).get(subscription(mode=mode))
    assert response.status_code == 200
    assert response.mimetype == "application/json"
    assert "attachment;" in response.headers["Content-Disposition"]
    assert response.headers["tun-enable"] == "1"
    assert response.headers['tun-type'] == 'default'
    assert response.headers["profile-update-interval"] == "1"
    assert response.headers["Cache-Control"].startswith("no-store")
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "Set-Cookie" not in response.headers
    exported = response.get_json()
    assert exported["dns"]["servers"] == ["1.1.1.1", "8.8.8.8"]
    vpn, = [item for item in exported["outbounds"] if item["tag"] == "vpn"]
    assert vpn["protocol"] == "wireguard"
    mapped = happ_peers.mode_mapping(PILOT)[mode]
    expected_key = re.search(r'PrivateKey = (\S+)',
                            (runtime.clients / f'{mapped}.conf').read_text()).group(1)
    expected_psk = re.search(r'PresharedKey = (\S+)',
                            (runtime.clients / f'{mapped}.conf').read_text()).group(1)
    assert vpn["settings"]["secretKey"] == expected_key
    assert vpn["settings"]["remoteDNS"] == ["1.1.1.1", "8.8.8.8"]
    peer, = vpn["settings"]["peers"]
    assert peer["endpoint"] == "vpn.example.test:51820"
    assert peer["publicKey"] == PUBLIC and peer["preSharedKey"] == expected_psk
    prefix = "happ://routing/onadd/"
    assert response.headers["routing"].startswith(prefix)
    routing = json.loads(base64.b64decode(response.headers["routing"].removeprefix(prefix)))
    assert routing["RemoteDNSIP"] == routing["DomesticDNSIP"] == "1.1.1.1"
    assert routing["RemoteDNSType"] == routing["DomesticDNSType"] == "DoU"


@pytest.mark.parametrize(('user_agent', 'expected_tun_type'), [
    ('Happ/4.7.2/Windows', 'xray'),
    ('Happ/4.8.2-beta/windows/640', 'xray'),
    ('Happ/4.8.3/Windows', 'xray'),
    ('Happ/4.8.11/windows/650', 'xray'),
    ('Happ/6.4.0/ios', 'default'),
    ('Happ/3.2.0/Android', 'default'),
    ('Happ/4.8.3/macOS', 'default'),
    ('Mozilla/5.0 (Windows NT 10.0)', 'default'),
])
def test_bundle_uses_xray_tun_for_all_windows_happ_versions(runtime, user_agent, expected_tun_type):
    client = browser(None)
    url = subscription(mode='bundle')
    original = client.get(url)

    response = client.get(url, headers={'User-Agent': user_agent})

    assert response.status_code == 200
    assert response.headers.get('tun-type') == expected_tun_type
    assert response.headers['tun-enable'] == '1'
    assert response.headers['routing'] == original.headers['routing']
    assert response.get_json() == original.get_json()


def test_subscription_presentation_uses_new_trusted_usage_without_collecting_or_leaking_history(
        runtime, monkeypatch, happ_usage_clock):
    from wg_panel import happ_runtime
    from wg_panel.happ_subscription_usage import record_sample

    entry = {'monthly': {'2026-11': {'rx': 999_000, 'tx': 123_000}}}
    start = datetime(2026, 11, 14, 22, tzinfo=UTC)
    record_sample(entry, generation='test', upload_bytes=100, download_bytes=200, sampled_at=start)
    record_sample(entry, generation='test', upload_bytes=223, download_bytes=656,
                  sampled_at=start + timedelta(minutes=1))
    traffic.save_traffic({PILOT: entry, SECOND: {'monthly': {'2026-11': {'rx': 10**12, 'tx': 10**12}}}})
    before = traffic.load_traffic()
    monkeypatch.setattr(happ_runtime, 'collect_traffic', lambda: pytest.fail('public request collected traffic'))
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    assert response.headers['subscription-userinfo'] == 'upload=123; download=456; total=0'
    assert response.headers['profile-web-page-url'].startswith(
        f'https://vpn.example.test/device/{PILOT}/happ/access/')
    assert 'support-url' not in response.headers
    announcement = base64.b64decode(response.headers['announce'].removeprefix('base64:')).decode()
    assert '11.2026' in announcement and 'с 15.11' not in announcement
    assert 'Безлимит' in announcement and announcement.startswith('Начните с «Умный VPN»')
    assert 'Обновили подписку? Переподключите VPN.' in announcement
    assert len(announcement) <= 200 and 'expire' not in response.headers['subscription-userinfo']
    assert traffic.load_traffic() == before


@pytest.mark.parametrize('history', [[], {PILOT: []}, {PILOT: {'happ_subscription_usage': {'version': 999}}}])
def test_invalid_optional_usage_never_blocks_subscription(runtime, history):
    traffic.save_traffic(history)
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200 and len(response.get_json()) == 2
    assert 'subscription-userinfo' not in response.headers
    assert 'support-url' not in response.headers


@pytest.mark.parametrize('mode', ['by-direct', 'ru-direct', 'by-ru-direct'])
def test_retired_country_modes_are_not_exported(runtime, mode):
    assert browser(None).get(subscription(mode=mode)).status_code == 404
    assert browser().get(f'/device/{PILOT}/happ/{mode}/download').status_code == 404
    assert browser().get(f'/device/{PILOT}/happ?mode={mode}').status_code == 404


def test_bundle_contains_two_distinct_transport_identities_and_shared_dns(runtime):
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'ai.example.org\n192.0.2.0/24', 0)
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    assert response.headers['Cache-Control'].startswith('no-store')
    assert base64.b64decode(response.headers['profile-title'].removeprefix('base64:')).decode() == '🛡️ Kabagun VPN'
    assert response.headers['tun-enable'] == '1'
    assert response.headers['tun-type'] == 'default'
    assert 'Set-Cookie' not in response.headers
    bundle = response.get_json()
    assert isinstance(bundle, list) and len(bundle) == 2
    assert len({item['remarks'] for item in bundle}) == 2
    assert [item['remarks'] for item in bundle] == [
        '🇫🇮 🧠 Умный VPN', '🇫🇮 🌐 Всё через VPN']
    assert happ_pilot.BUNDLE_MODES == ('custom', 'all')
    for mode, item in zip(happ_pilot.BUNDLE_MODES, bundle, strict=True):
        assert item == browser(None).get(subscription(mode=mode)).get_json()
        assert item['dns']['servers'] == ['1.1.1.1', '8.8.8.8']
        assert 0 < len(item['meta']['serverDescription']) <= 30
    settings = [next(o for o in item['outbounds'] if o['tag'] == 'vpn')['settings']
                for item in bundle]
    assert len({item['secretKey'] for item in settings}) == 2
    assert len({tuple(item['address']) for item in settings}) == 2
    assert len({item['peers'][0]['preSharedKey'] for item in settings}) == 2
    assert len({(item['peers'][0]['publicKey'], item['peers'][0]['endpoint'])
                for item in settings}) == 1
    assert bundle[0]['routing']['rules'][-1]['outboundTag'] == 'direct'
    assert bundle[1]['routing']['rules'][-1]['outboundTag'] == 'vpn'
    assert any(rule.get('domain') == ['domain:ai.example.org']
               and rule['outboundTag'] == 'vpn' for rule in bundle[0]['routing']['rules'])
    routing = json.loads(base64.b64decode(
        response.headers['routing'].removeprefix('happ://routing/onadd/')))
    assert {'geoip:by', 'geoip:ru'}.isdisjoint(routing['DirectIp'])
    assert len(routing['DirectIp']) == len(set(routing['DirectIp']))
    assert routing['RemoteDNSIP'] == routing['DomesticDNSIP'] == '1.1.1.1'
    assert routing['ProxyIp'] == ['1.1.1.1']
    assert routing['Geoipurl'].endswith('/geoip.dat')
    assert browser().get(f'/device/{PILOT}/happ/bundle/download').get_json() == bundle


def test_vless_bundle_pairs_wireguard_with_default_network_settings(runtime, monkeypatch):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime

    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'ai.example.org\n192.0.2.0/24', 0)
    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, selected: VLESS if selected == 'vless-reality' else {})
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    bundle = response.get_json()
    assert [profile['remarks'] for profile in bundle] == [
        '🇫🇮 🧠 Умный VPN', '🇫🇮 🧠 Умный VPN · WireGuard',
        '🇫🇮 🌐 Весь интернет', '🇫🇮 🌐 Весь интернет · WireGuard',
    ]
    protocols = [next(o for o in p['outbounds'] if o['tag'] == 'vpn') for p in bundle]
    assert [out['protocol'] for out in protocols] == ['vless', 'wireguard'] * 2
    assert len({out['settings']['secretKey'] for out in protocols[1::2]}) == 2
    assert [p['outbounds'][0]['tag'] for p in bundle] == [
        'direct', 'direct', 'vpn', 'vpn']
    for profile in bundle:
        assert profile['dns'] == {'servers': ['8.8.8.8', '1.1.1.1'], 'queryStrategy': 'UseIP'}
        assert all(outbound['tag'] != 'dns-out' for outbound in profile['outbounds'])
        assert profile['routing']['domainStrategy'] == 'IPIfNonMatch'
        rules = profile['routing']['rules']
        assert rules[0] == {'type': 'field', 'outboundTag': 'block', 'protocol': ['quic']}
        assert all(rule.get('port') != '53' and rule.get('network') != 'tcp,udp' for rule in rules)
        assert all(inbound['sniffing']['routeOnly'] for inbound in profile['inbounds'])
        direct = next(o for o in profile['outbounds'] if o['tag'] == 'direct')
        assert direct['settings']['domainStrategy'] == 'UseIPv4'
        assert 'domainStrategy' not in direct['streamSettings']['sockopt']
    numeric_fallback = {'type': 'field', 'ip': ['0.0.0.0/0', '::/0'], 'outboundTag': 'direct'}
    for profile in bundle[:2]:
        rules = profile['routing']['rules']
        assert rules[-1] == numeric_fallback and rules.count(numeric_fallback) == 1
        assert any(rule.get('ip') == ['192.0.2.0/24'] and rule['outboundTag'] == 'vpn'
                   for rule in rules[:-1])
        assert any(rule.get('domain') == ['domain:ai.example.org'] and rule['outboundTag'] == 'vpn'
                   for rule in rules[:-1])
    vpn_fallback = {**numeric_fallback, 'outboundTag': 'vpn'}
    for profile in bundle[2:]:
        rules = profile['routing']['rules']
        assert rules[-1] == vpn_fallback and rules.count(vpn_fallback) == 1
        assert numeric_fallback not in rules
        assert any('192.168.0.0/16' in rule.get('ip', []) and rule['outboundTag'] == 'direct'
                   for rule in rules[:-1])
    routing = json.loads(base64.b64decode(
        response.headers['routing'].removeprefix('happ://routing/onadd/')))
    assert routing['RemoteDNSIP'] == routing['DomesticDNSIP'] == '1.1.1.1'
    assert routing['DomainStrategy'] == 'IPIfNonMatch'
    assert browser().get(f'/device/{PILOT}/happ/bundle/download').get_json() == bundle

    windows_profiles = [{**profile, 'remarks': profile['remarks'].removesuffix(' · WireGuard')}
                        for profile in bundle[1::2]]
    for user_agent, tun_type, expected in (
        ('Happ/4.7.2/Windows', 'xray', windows_profiles),
        ('Happ/4.8.3/macOS', 'default', windows_profiles),
        ('Happ/6.4.0/ios', 'default', bundle[::2]),
        ('Happ/3.2.0/Android', 'default', bundle[::2]),
    ):
        platform_bundle = browser(None).get(subscription(mode='bundle'), headers={'User-Agent': user_agent})
        assert platform_bundle.status_code == 200
        assert platform_bundle.get_json() == expected
        assert platform_bundle.headers['tun-type'] == tun_type
        assert platform_bundle.headers['routing'] == response.headers['routing']
        assert 'User-Agent' in platform_bundle.vary


@pytest.mark.parametrize(('user_agent', 'protocol'), [
    ('Happ/4.8.11/Windows', 'wireguard'),
    ('Happ/4.8.11/macOS/123', 'wireguard'),
    ('Happ/6.4.0/iOS', 'vless'),
    ('Happ/3.2.0/Android', 'vless'),
])
def test_platform_subscription_overrides_hysteria_default(runtime, monkeypatch, user_agent, protocol):
    from test_happ_transports import HYS, VLESS

    from wg_panel import happ_runtime

    monkeypatch.setattr(happ_runtime, 'settings', lambda: {'client_transport': 'hysteria2'})
    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'hysteria2', 'title': 'Hysteria2', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, selected: {'hysteria2': HYS, 'vless-reality': VLESS, 'wireguard': {}}[selected])

    response = browser(None).get(subscription(mode='bundle'), headers={'User-Agent': user_agent})
    assert response.status_code == 200
    assert [next(out['protocol'] for out in profile['outbounds'] if out['tag'] == 'vpn')
            for profile in response.get_json()] == [protocol] * 2


@pytest.mark.parametrize(('user_agent', 'transport', 'trial_suffix'), [
    ('Happ/6.4.0/iOS', 'vless', ' dns-xray-first'), ('Happ/6.4.0/iOS', 'vless', ''),
    ('Happ/4.8.11/Windows', 'wireguard', None),
])
def test_smart_split_dns_updates_only_existing_smart_profile(runtime, monkeypatch, user_agent, transport, trial_suffix):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime, happ_split_dns

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, selected: VLESS if selected == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'selected.example.org\n192.0.2.0/24', 0)
    if trial_suffix is not None:
        nonce = wireguard.get_device(PILOT)['happ_subscription_nonce']
        (runtime.data / 'happ_xray_dns_trial').write_text(
            hashlib.sha256(nonce.encode('ascii')).hexdigest() + trial_suffix)
    client = browser(None)
    headers = {'User-Agent': user_agent}
    urls = [subscription(name, 'bundle') for name in (PILOT, SECOND, FOREIGN)]
    initial = [client.get(url, headers=headers) for url in urls]
    marker = runtime.data / happ_split_dns.ACCOUNT_MARKER
    marker.write_text(identity + '\n')
    for url, previous in zip(urls[:2], initial[:2], strict=True):
        response = client.get(url, headers=headers)
        assert response.status_code == previous.status_code == 200
        assert response.headers['routing'] == previous.headers['routing']
        before, after = previous.get_json(), response.get_json()
        names = [entry['remarks'] for entry in before]
        assert [entry['remarks'] for entry in after] == names
        smart = next((i for i, name in enumerate(names) if name.endswith(' · DNS Xray')), 0)
        assert before[:smart] == after[:smart] and before[smart + 1:] == after[smart + 1:]
        profile = after[smart]
        assert profile['meta'] == before[smart]['meta']
        outbounds = {out['tag']: out for out in profile['outbounds']}
        assert outbounds['vpn'] == next(out for out in before[smart]['outbounds'] if out['tag'] == 'vpn')
        assert outbounds['vpn']['protocol'] == transport
        assert outbounds['dns-out']['streamSettings']['sockopt']['dialerProxy'] == 'direct'
        dns_out = outbounds['dns-out']['settings']
        assert dns_out['rewriteAddress'] == profile['dns']['servers'][0]['address']
        assert dns_out['rewritePort'] == 53
        rules = profile['routing']['rules']
        assert [rule['outboundTag'] for rule in rules if rule.get('port') == '53'] == ['dns-out']
        numeric_fallback = {'type': 'field', 'ip': ['0.0.0.0/0', '::/0'], 'outboundTag': 'direct'}
        if profile['routing']['domainStrategy'] == 'IPIfNonMatch':
            assert rules[-1] == numeric_fallback and rules.count(numeric_fallback) == 1
        else:
            assert numeric_fallback not in rules
        domains = [d for rule in rules if rule['outboundTag'] == 'vpn' for d in rule.get('domain', [])]
        assert 'domain:selected.example.org' in domains
        assert profile['dns']['disableFallbackIfMatch']
        for server in profile['dns']['servers']:
            route = next(rule for rule in rules if rule.get('inboundTag') == [server['tag']])
            if 'domains' in server:
                assert route['outboundTag'] == 'vpn' and server['domains'] == domains and server['skipFallback']
                assert server.get('queryStrategy') == ('UseIPv4' if transport == 'wireguard' else None)
            else:
                assert route['outboundTag'] == 'direct'
                assert 'queryStrategy' not in server
        queries = outbounds['dns-out']['settings']['rules']
        address_types, empty_types = ('1', '28,64,65') if transport == 'wireguard' else ('1,28', '64,65')
        assert [(rule['qType'], rule['action']) for rule in queries if 'qType' in rule] == [
            (address_types, 'hijack'), (empty_types, 'return')]
        assert queries[1]['rCode'] == 0
        assert all(rule['domain'] == domains for rule in queries[:-1])
        assert queries[-2]['rCode'] == 5 and queries[-1] == {'action': 'direct'}
    assert client.get(urls[2], headers=headers).data == initial[2].data
    assert not happ_split_dns.enabled_for({**wireguard.get_device(PILOT), 'safe_internet': True})
    marker.write_bytes(identity.encode() + b'\nextra')
    assert client.get(urls[0], headers=headers).data == initial[0].data


def test_smart_split_dns_keeps_aaaa_for_dual_stack_wireguard():
    from wg_panel import happ_split_dns

    domains = ['domain:selected.example.org']
    profile = {
        'outbounds': [{'tag': 'vpn', 'protocol': 'wireguard', 'settings': {
            'address': ['192.0.2.2/32', '2001:db8::2/128'],
        }}],
        'routing': {'domainStrategy': 'IPIfNonMatch', 'rules': [
            {'type': 'field', 'domain': domains, 'outboundTag': 'vpn'},
        ]},
    }
    happ_split_dns.configure(profile, ['192.0.2.53'])
    dns_out = next(out for out in profile['outbounds'] if out['tag'] == 'dns-out')
    assert dns_out['settings']['rules'][0] == {'domain': domains, 'qType': '1,28', 'action': 'hijack'}
    assert all('queryStrategy' not in server for server in profile['dns']['servers'])


@pytest.mark.parametrize('resolvers, retry', [
    (['192.0.2.53'], False),
    (['192.0.2.53', '192.0.2.53'], False),
    (['192.0.2.53', '198.51.100.53'], True),
])
def test_smart_empty_domain_list_only_shortens_timeout_if_a_backup_exists(resolvers, retry):
    from wg_panel import happ_split_dns

    profile = {
        'outbounds': [{'tag': 'vpn', 'protocol': 'vless'}, {'tag': 'direct', 'settings': {}}],
        'routing': {'rules': []},
    }
    happ_split_dns.configure(profile, resolvers, split=True, ipv4_only=True)
    servers = profile['dns']['servers']
    addresses = [resolvers[0], 'tcp://' + resolvers[1], resolvers[1]] if retry else resolvers
    assert [s['address'] for s in servers] == addresses
    assert all(s['tag'] == 'split-dns-direct' for s in servers)
    assert [s.get('timeoutMs') for s in servers] == (
        [1000, 3500, None] if retry else [None] * len(resolvers))
    dns = next(o for o in profile['outbounds'] if o['tag'] == 'dns-out')
    assert ({'qType': '1', 'action': 'hijack'} in dns['settings']['rules']) == retry
    assert dns['settings']['rewriteAddress'] == resolvers[0]


@pytest.mark.parametrize('platform', ['Windows', 'iOS', 'Android'])
def test_account_ipv4_uses_existing_modes_and_keeps_dns_routes(runtime, monkeypatch, platform):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime, happ_split_dns

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, selected: VLESS if selected == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'selected.example.org\n192.0.2.0/24', 0)
    (runtime.data / happ_split_dns.ACCOUNT_MARKER).write_text(identity)
    client = browser(None)
    headers = {'User-Agent': f'Happ/4.8.14/{platform}'}
    urls = [subscription(device, 'bundle') for device in (PILOT, SECOND, FOREIGN)]
    before = [client.get(url, headers=headers) for url in urls]
    opt_in = runtime.data / happ_split_dns.IPV4_ACCOUNT_MARKER
    opt_in.write_text(identity + '\n')
    for url, previous in zip(urls[:2], before[:2], strict=True):
        response = client.get(url, headers=headers)
        assert response.status_code == previous.status_code == 200
        assert response.headers['routing'] == previous.headers['routing']
        profiles = response.get_json()
        assert len(profiles) == 2
        for index, (old, profile) in enumerate(zip(previous.get_json(), profiles, strict=True)):
            assert profile['remarks'] == old['remarks'] and profile['inbounds'] == old['inbounds']
            assert profile['outbounds'][0]['tag'] == old['outbounds'][0]['tag']
            outs = {out['tag']: out for out in profile['outbounds']}
            old_vpn = next(out for out in old['outbounds'] if out['tag'] == 'vpn')
            assert outs['vpn'] == {**old_vpn, 'targetStrategy': 'ForceIPv4'}
            assert outs['direct']['settings']['domainStrategy'] == 'ForceIPv4'
            assert profile['dns']['queryStrategy'] == 'UseIPv4'
            dns_out = outs['dns-out']
            fallback = 'direct' if index == 0 else 'vpn'
            assert dns_out['streamSettings']['sockopt']['dialerProxy'] == fallback
            query_rules = dns_out['settings']['rules']
            assert query_rules[0] == {'qType': '28,64,65,255', 'action': 'return', 'rCode': 0}
            assert query_rules[1]['action'] == 'hijack' and query_rules[1]['qType'] == '1'
            assert ('domain' in query_rules[1]) == (index == 0)
            assert query_rules[-1] == {'action': 'direct'}
            rules = profile['routing']['rules']
            routes = {r['inboundTag'][0]: r['outboundTag'] for r in rules if 'inboundTag' in r}
            for server in profile['dns']['servers']:
                assert routes[server['tag']] == ('vpn' if 'domains' in server else fallback)
            guard = rules.index({'type': 'field', 'ip': ['::/0'], 'outboundTag': 'block'})
            assert rules[guard - 1] == {'type': 'field', 'network': 'tcp,udp',
                                        'port': '53', 'outboundTag': 'dns-out'}
            assert rules[guard + 1:] == [r for r in old['routing']['rules']
                                         if 'inboundTag' not in r and r.get('port') != '53']
    assert client.get(urls[2], headers=headers).data == before[2].data
    assert not happ_split_dns.enabled_for({**wireguard.get_device(PILOT), 'safe_internet': True},
                                          happ_split_dns.IPV4_ACCOUNT_MARKER)
    opt_in.unlink()
    assert client.get(urls[0], headers=headers).data == before[0].data


@pytest.mark.parametrize(('platform', 'source_transport', 'expected_transport'), [
    ('Windows', 'vless-reality', 'wireguard'), ('iOS', 'vless-reality', 'vless'),
    ('Android', 'hysteria2', 'vless'), ('Windows', 'wireguard', 'wireguard'),
])
def test_global_network_policy_reaches_regular_accounts_and_downloads(
        runtime, monkeypatch, platform, source_transport, expected_transport):
    from test_happ_transports import HYS, VLESS

    from wg_panel import happ_runtime, happ_split_dns

    users = core.load_users()
    users[OTHER]['role'] = 'user'
    core.save_users(users)
    if source_transport != 'wireguard':
        monkeypatch.setattr(happ_runtime, 'settings', lambda: {'client_transport': source_transport})
        monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
            {'id': source_transport, 'title': source_transport, 'available': True}])
        monkeypatch.setattr(happ_runtime, 'client_settings',
                            lambda _device, kind: {'vless-reality': VLESS, 'hysteria2': HYS, 'wireguard': {}}[kind])
    happ_pilot.save_rules(users[OTHER]['account_id'], 'listed.example.org', 0)
    for marker in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_bytes(b'all\r\n')
    url = subscription(FOREIGN, 'bundle')
    client = browser(None)
    headers = {'User-Agent': f'Happ/4.8.14/{platform}'}
    assert client.get(url, headers=headers).status_code == 404
    monkeypatch.setitem(app.config, 'HAPP_ROLLOUT_ENABLED', True)
    bundle = client.get(url, headers=headers)
    assert bundle.status_code == 200 and len(bundle.get_json()) == 2
    assert browser(OTHER).get(f'/device/{FOREIGN}/happ/bundle/download', headers=headers).get_json() == bundle.get_json()

    def check_resolvers(profile, smart):
        dns = profile['dns']
        assert 'enableParallelQuery' not in dns
        assert dns['disableFallbackIfMatch']
        servers = dns['servers']
        assert all(isinstance(server, dict) for server in servers)
        assert len(servers) == (6 if smart else 3)
        for i in range(0, len(servers), 3):
            first, tcp, last = servers[i:i + 3]
            assert first['address'] != last['address']
            assert first.get('timeoutMs') == (1000 if smart else None)
            assert 'timeoutMs' not in last
            assert tcp == {**last, 'address': 'tcp://' + last['address'], 'timeoutMs': 3500}
        if not smart:
            assert all(s['tag'] == 'ipv4-dns-vpn' for s in servers)
            return
        assert [s['tag'] for s in servers] == ['split-dns-vpn'] * 3 + ['split-dns-direct'] * 3
        assert all(server['skipFallback'] for server in servers[:3])
        assert len({server['address'].removeprefix('tcp://') for server in servers}) == 2
        outbound = next(o for o in profile['outbounds'] if o['tag'] == 'dns-out')
        queries = outbound['settings']['rules']
        assert queries[1:] == [
            {'domain': ['domain:listed.example.org'], 'qType': '1', 'action': 'hijack'},
            {'domain': ['domain:listed.example.org'], 'action': 'return', 'rCode': 5},
            {'qType': '1', 'action': 'hijack'},
            {'action': 'direct'},
        ]

    for profile in bundle.get_json():
        smart = 'Умный' in profile['remarks']
        check_resolvers(profile, smart)
        outs = {o['tag']: o for o in profile['outbounds']}
        assert outs['vpn']['protocol'] == expected_transport
        assert outs['vpn']['targetStrategy'] == 'ForceIPv4'
        assert outs['dns-out']['streamSettings']['sockopt']['dialerProxy'] == ('direct' if smart else 'vpn')
        assert [s['domains'] for s in profile['dns']['servers'] if 'domains' in s] == (
            [['domain:listed.example.org']] * 3 if smart else [])
    for mode in MODES:
        single = client.get(subscription(FOREIGN, mode), headers=headers)
        assert single.status_code == 200
        profile = single.get_json()
        check_resolvers(profile, mode == 'custom')
        assert profile['dns']['queryStrategy'] == 'UseIPv4'
        assert {'type':'field', 'ip':['::/0'], 'outboundTag':'block'} in profile['routing']['rules']
        assert profile['routing']['domainStrategy'] == 'IPIfNonMatch'
        default = 'direct' if mode == 'custom' else 'vpn'
        assert profile['outbounds'][0]['tag'] == default
        assert profile['routing']['rules'][-1] == {
            'type': 'field', 'ip': ['0.0.0.0/0', '::/0'], 'outboundTag': default,
        }
        assert profile == browser(OTHER).get(f'/device/{FOREIGN}/happ/{mode}/download', headers=headers).get_json()


@pytest.mark.parametrize('platform', ['iOS', 'Windows', 'Android'])
def test_doh_trial_updates_only_owner_native_and_xray_dns(runtime, monkeypatch, platform):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime
    from wg_panel import happ_split_dns as sd

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, kind: VLESS if kind == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    for marker in (sd.ACCOUNT_MARKER, sd.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_bytes(b'all\n')
    (runtime.data / sd.RECOVERY_ACCOUNT_MARKER).write_text(identity)
    client = browser(None)
    headers = {'User-Agent': f'Happ/6.5.0/{platform}'}
    urls = [subscription(name, 'bundle') for name in (PILOT, SECOND, FOREIGN)]
    urls.extend(subscription(PILOT, mode) for mode in happ_pilot.BUNDLE_MODES)
    before = [client.get(url, headers=headers) for url in urls]
    selector = runtime.data / sd.DOH_ACCOUNT_MARKER
    selector.write_text('all')
    assert client.get(urls[0], headers=headers).data == before[0].data
    selector.write_text(identity + '\n')
    for url, previous in zip(urls, before, strict=True):
        response = client.get(url, headers=headers)
        assert response.status_code == previous.status_code == 200
        if url == urls[2]:
            assert response.data == previous.data
            assert response.headers['routing'] == previous.headers['routing']
            continue
        prefix = 'happ://routing/onadd/'
        native = json.loads(base64.b64decode(response.headers['routing'].removeprefix(prefix)))
        for side in ('Remote', 'Domestic'):
            assert native[side + 'DNSType'] == 'DoH'
            assert native[side + 'DNSDomain'] == 'https://cloudflare-dns.com/dns-query'
            assert native[side + 'DNSIP'] == '1.1.1.1'
        expected = previous.get_json()
        for profile in expected if isinstance(expected, list) else [expected]:
            servers = profile['dns']['servers']
            servers[:] = [s for s in servers if not s['address'].startswith('tcp://')]
            for server in servers:
                server['address'] = 'https://' + server['address'] + '/dns-query'
            if servers[0]['tag'] == 'ipv4-dns-vpn':
                servers[1]['timeoutMs'] = sd.TCP_RETRY_TIMEOUT_MS
        assert response.get_json() == expected
    selector.unlink()
    assert client.get(urls[0], headers=headers).data == before[0].data


@pytest.mark.parametrize('platform', ['iOS', 'Windows', 'Android'])
def test_xray_only_doh_keeps_plain_tunnel_dns_for_selected_subscriptions(runtime, monkeypatch, platform):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime
    from wg_panel import happ_split_dns as sd
    from wg_panel.happ_subscription_profiles import QUIC_ACCOUNT_MARKER

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, kind: VLESS if kind == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    for marker in (sd.ACCOUNT_MARKER, sd.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_text('all')
    for marker in (sd.RECOVERY_ACCOUNT_MARKER, sd.DOH_ACCOUNT_MARKER, QUIC_ACCOUNT_MARKER):
        (runtime.data / marker).write_text(identity)
    client = browser(None)
    headers = {'User-Agent': f'Happ/6.6.0/{platform}'}
    urls = [subscription(name, 'bundle') for name in (PILOT, SECOND, FOREIGN)]
    urls.extend(subscription(PILOT, mode) for mode in happ_pilot.BUNDLE_MODES)
    before = [client.get(url, headers=headers) for url in urls]
    selector = runtime.data / 'happ_xray_doh_devices'
    nonce = wireguard.get_device(PILOT)['happ_subscription_nonce']
    digest = hashlib.sha256(nonce.encode('ascii')).hexdigest()
    for invalid in ('all', digest + '\nbad'):
        selector.write_text(invalid)
        assert client.get(urls[0], headers=headers).headers['routing'] == before[0].headers['routing']
    selector.write_text(digest + '\n')
    prefix = 'happ://routing/onadd/'
    for url, previous in zip(urls, before, strict=True):
        response = client.get(url, headers=headers)
        assert response.status_code == previous.status_code == 200
        assert response.data == previous.data
        if url in urls[1:3]:
            assert response.headers['routing'] == previous.headers['routing']
            continue
        native = json.loads(base64.b64decode(previous.headers['routing'].removeprefix(prefix)))
        for side in ('Remote', 'Domestic'):
            assert native[side + 'DNSType'] == 'DoH'
            native[side + 'DNSType'] = 'DoU'
            native[side + 'DNSDomain'] = ''
        assert json.loads(base64.b64decode(response.headers['routing'].removeprefix(prefix))) == native
        profiles = response.get_json()
        for p in profiles if isinstance(profiles, list) else [profiles]:
            assert all(s['address'].startswith('https://') for s in p['dns']['servers'])
            assert {'type': 'field', 'network': 'tcp,udp', 'port': '53',
                    'outboundTag': 'dns-out'} in p['routing']['rules']
    selector.unlink()
    assert client.get(urls[0], headers=headers).headers['routing'] == before[0].headers['routing']


@pytest.mark.parametrize('platform', ['iOS', 'Windows', 'Android'])
def test_quic_trial_only_removes_the_standard_block_for_one_owner(runtime, monkeypatch, platform):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime, happ_split_dns
    from wg_panel.happ_subscription_profiles import QUIC_ACCOUNT_MARKER

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, kind: VLESS if kind == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    for marker in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_text('all')
    (runtime.data / happ_split_dns.DOH_ACCOUNT_MARKER).write_text(identity)
    client = browser(None)
    headers = {'User-Agent': f'Happ/6.5.0/{platform}'}
    urls = [subscription(name, 'bundle') for name in (PILOT, SECOND)]
    urls.extend(subscription(PILOT, mode) for mode in happ_pilot.BUNDLE_MODES)
    control = subscription(FOREIGN, 'bundle')
    before = {url: client.get(url, headers=headers) for url in [*urls, control]}
    selector = runtime.data / QUIC_ACCOUNT_MARKER
    selector.write_text('all')
    assert client.get(urls[0], headers=headers).data == before[urls[0]].data
    selector.write_text(identity + '\n')
    assert not happ_split_dns.enabled_for(
        {**wireguard.get_device(PILOT), 'safe_internet': True}, QUIC_ACCOUNT_MARKER)
    for url, previous in before.items():
        response = client.get(url, headers=headers)
        assert response.status_code == previous.status_code == 200
        for header in ('routing', 'tun-type', 'tun-enable', 'profile-title'):
            assert response.headers[header] == previous.headers[header]
        if url == control:
            assert response.data == previous.data
            continue
        expected = previous.get_json()
        for profile in expected if isinstance(expected, list) else [expected]:
            profile['routing']['rules'].remove({
                'type': 'field', 'protocol': ['quic'], 'outboundTag': 'block',
            })
        assert response.get_json() == expected
    selector.unlink()
    assert client.get(urls[0], headers=headers).data == before[urls[0]].data


def test_doh_trial_preserves_system_and_skips_unknown_resolvers(runtime):
    from wg_panel import happ_split_dns as sd

    identity = core.load_users()[ADMIN]['account_id']
    (runtime.data / sd.DOH_ACCOUNT_MARKER).write_text(identity)
    device = {'owner': ADMIN, 'safe_internet': False}
    routing = browser(None).get(subscription()).headers['routing']
    profile = {'dns': {'servers': [{'tag': 'split-dns-vpn', 'address': '1.1.1.1'}, 'localhost']}}
    before = copy.deepcopy(profile)
    other = {'dns': {'servers': [{'tag': 'split-dns-vpn', 'address': '192.0.2.1'}]}}
    assert sd.apply_doh_trial(device, [profile, other], routing) == routing
    assert sd.apply_doh_trial(dict(device, safe_internet=True), profile, routing) == routing
    assert profile == before
    assert sd.apply_doh_trial(device, profile, routing) != routing
    assert profile['dns']['servers'][-1] == 'localhost'


@pytest.mark.parametrize('platform', ['iOS', 'Windows', 'Android'])
def test_parallel_dns_pilot_only_changes_smart_for_the_selected_account(
        runtime, monkeypatch, platform):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime, happ_split_dns

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, kind: VLESS if kind == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    for marker in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_bytes(b'all\n')
    client = browser(None)
    headers = {'User-Agent': f'Happ/6.5.0/{platform}'}
    urls = [subscription(name, 'bundle') for name in (PILOT, SECOND, FOREIGN)]
    urls.extend(subscription(PILOT, mode) for mode in MODES)
    before = [client.get(url, headers=headers) for url in urls]
    marker = runtime.data / happ_split_dns.PARALLEL_ACCOUNT_MARKER
    marker.write_text(identity + '\n')
    for url, previous in zip(urls, before, strict=True):
        response = client.get(url, headers=headers)
        assert response.status_code == previous.status_code == 200
        assert response.headers.get('routing') == previous.headers.get('routing')
        expected = previous.get_json()
        if url in urls[:2] or url == subscription(PILOT, 'custom'):
            smart = expected[0] if isinstance(expected, list) else expected
            assert 'enableParallelQuery' not in smart['dns']
            assert smart['dns']['disableFallbackIfMatch']
            smart['dns']['enableParallelQuery'] = True
            smart['dns']['servers'] = [
                s for s in smart['dns']['servers'] if not s['address'].startswith('tcp://')]
            for server in smart['dns']['servers']:
                server.pop('timeoutMs', None)
            dns = next(o for o in smart['outbounds'] if o['tag'] == 'dns-out')
            queries = dns['settings']['rules']
            assert queries[-3]['domain'] == ['domain:listed.example.org']
            assert queries[-3]['action'] == 'return'
            assert queries[-2] == {'qType': '1', 'action': 'hijack'}
        assert response.get_json() == expected
    assert browser(ADMIN).get(
        f'/device/{PILOT}/happ/bundle/download', headers=headers,
    ).get_json() == client.get(urls[0], headers=headers).get_json()
    marker.unlink()
    assert client.get(urls[0], headers=headers).data == before[0].data


@pytest.mark.parametrize('marker_name, index', [
    ('PARALLEL_ACCOUNT_MARKER', 2), ('RECOVERY_ACCOUNT_MARKER', 3),
])
def test_dns_pilots_require_an_exact_account_and_both_standard_policies(runtime, marker_name, index):
    from wg_panel import happ_split_dns

    device = wireguard.get_device(PILOT)
    identity = core.load_users()[ADMIN]['account_id']
    pilot = runtime.data / getattr(happ_split_dns, marker_name)
    pilot.write_text(identity)
    assert not happ_split_dns.policy_for(device)[index]
    (runtime.data / happ_split_dns.ACCOUNT_MARKER).write_text('all')
    assert not happ_split_dns.policy_for(device)[index]
    (runtime.data / happ_split_dns.IPV4_ACCOUNT_MARKER).write_text('all')
    assert happ_split_dns.policy_for(device)[index]
    assert not happ_split_dns.policy_for({**device, 'safe_internet': True})[index]
    assert not happ_split_dns.policy_for(wireguard.get_device(FOREIGN))[index]
    for invalid in ('all', 'all\n', identity + '\nextra', '', 'x' * 64):
        pilot.write_text(invalid)
        assert not happ_split_dns.policy_for(device)[index]


@pytest.mark.parametrize('platform', ['iOS', 'Windows'])
def test_system_dns_trial_expires_and_only_affects_one_smart_subscription(
        runtime, monkeypatch, platform):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime, happ_split_dns

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, kind: VLESS if kind == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    for marker in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_bytes(b'all\n')
    pilot = runtime.data / happ_split_dns.PARALLEL_ACCOUNT_MARKER
    pilot.write_text(identity)
    device = wireguard.get_device(PILOT)
    digest = hashlib.sha256(device['happ_subscription_nonce'].encode('ascii')).hexdigest()
    clock = 1800000000
    monkeypatch.setattr(happ_split_dns, 'time', lambda: clock)
    trial = runtime.data / happ_split_dns.SYSTEM_DNS_TRIAL
    client = browser(None)
    headers = {'User-Agent': f'Happ/6.5.0/{platform}'}
    urls = [subscription(PILOT, 'bundle'), subscription(PILOT), subscription(SECOND, 'bundle')]

    def read():
        responses = [client.get(url, headers=headers) for url in urls]
        assert all(r.status_code == 200 for r in responses)
        return [(r.get_json(), r.headers.get('routing')) for r in responses]

    baseline = read()
    for invalid in ('all', digest, f'{digest} {clock + 301}', f'{digest} {clock + 10}\nX'):
        trial.write_text(invalid)
        assert not happ_split_dns.system_dns_trial_for(device)
    trial.write_bytes(f'{digest} {clock + 300}\n'.encode('ascii'))
    assert not happ_split_dns.system_dns_trial_for({**device, 'safe_internet': True})
    assert not happ_split_dns.system_dns_trial_for({**device, 'happ_subscription_nonce': 'a' * 64})
    expected = copy.deepcopy(baseline)
    for profile in (expected[0][0][0], expected[1][0]):
        servers = profile['dns']['servers']
        assert len(servers) == 4 and all(s['skipFallback'] for s in servers[:2])
        servers[2:] = ['localhost']
    assert read() == expected
    clock += 299
    assert read() == expected
    clock += 1
    assert read() == baseline
    trial.write_text(f'{digest} {clock + 120}')
    pilot.unlink()
    assert 'localhost' not in read()[0][0][0]['dns']['servers']


@pytest.mark.parametrize('platform', ['iOS', 'Windows', 'Android'])
@pytest.mark.parametrize('recovery', [False, True])
def test_system_dns_opt_in_is_per_subscription_with_independent_rollback(
        runtime, monkeypatch, platform, recovery):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime, happ_split_dns

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, kind: VLESS if kind == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    for marker in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_bytes(b'all\n')
    pilot = runtime.data / (happ_split_dns.RECOVERY_ACCOUNT_MARKER if recovery
                            else happ_split_dns.PARALLEL_ACCOUNT_MARKER)
    pilot.write_text(identity)
    devices = [wireguard.get_device(name) for name in (PILOT, SECOND, FOREIGN)]
    keys = [hashlib.sha256(d['happ_subscription_nonce'].encode('ascii')).hexdigest().encode('ascii')
            for d in devices]
    selector = runtime.data / happ_split_dns.SYSTEM_DNS_DEVICES
    client = browser(None)
    headers = {'User-Agent': f'Happ/6.5.0/{platform}'}
    urls = [subscription(name, 'bundle') for name in (PILOT, SECOND, FOREIGN)]
    urls.extend(subscription(PILOT, mode) for mode in MODES)

    def read():
        responses = [client.get(url, headers=headers) for url in urls]
        assert all(r.status_code == 200 for r in responses)
        return [(r.get_json(), r.headers.get('routing')) for r in responses]

    baseline = read()
    if recovery:
        regular = baseline[2][0][0]['dns']
        assert regular['servers'][1]['address'].startswith('tcp://')
        assert 'enableParallelQuery' not in regular
        smart = baseline[0][0][0]['dns']
        assert 'enableParallelQuery' not in smart and smart['disableFallbackIfMatch']
        assert len(smart['servers']) == 6
        for i in (0, 3):
            first, backup, tcp = smart['servers'][i:i + 3]
            assert first['timeoutMs'] == 1000 and backup['timeoutMs'] == 3000
            assert first['address'] != backup['address']
            assert tcp == {**{k: v for k, v in first.items() if k != 'timeoutMs'},
                           'address': 'tcp://' + first['address']}
            assert ('domains' in tcp) == (i == 0)
        for p in baseline[0][0][1:]:
            assert p['dns']['servers'][1]['address'].startswith('tcp://')
        older = runtime.data / happ_split_dns.PARALLEL_ACCOUNT_MARKER
        older.write_text(identity)
        assert read() == baseline
        older.unlink()
    for invalid in (b'all', b'', keys[0] + b'\nx', b'\n' + keys[0], (keys[0] + b'\n') * 64):
        selector.write_bytes(invalid)
        assert not happ_split_dns.system_dns_for(devices[0])
    selector.write_bytes(b'\r\n'.join(keys) + b'\r\n')
    assert not happ_split_dns.system_dns_for({**devices[0], 'safe_internet': True})
    assert not happ_split_dns.system_dns_for({**devices[0], 'happ_subscription_nonce': 'invalid'})
    expected = copy.deepcopy(baseline)
    count = 3 if recovery else 2
    for profile in (expected[0][0][0], expected[1][0][0],
                    expected[urls.index(subscription(PILOT, 'custom'))][0]):
        profile['dns']['servers'][count:] = ['localhost']
    assert read() == expected
    selector.write_bytes(keys[1])
    expected = copy.deepcopy(baseline)
    expected[1][0][0]['dns']['servers'][count:] = ['localhost']
    assert read() == expected
    pilot.unlink()
    assert 'localhost' not in read()[1][0][0]['dns']['servers']
    pilot.write_text(identity)
    selector.unlink()
    assert read() == baseline


@pytest.mark.parametrize("with_doh", [False, True])
def test_windows_system_resolver_preserves_modes_and_is_scoped_to_one_bundle(runtime, with_doh):
    from wg_panel import happ_split_dns

    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    device = wireguard.get_device(PILOT)
    digest = hashlib.sha256(device['happ_subscription_nonce'].encode('ascii')).hexdigest()
    if with_doh:
        for name in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER):
            (runtime.data / name).write_bytes(b'all')
        for name in (happ_split_dns.RECOVERY_ACCOUNT_MARKER, happ_split_dns.DOH_ACCOUNT_MARKER):
            (runtime.data / name).write_text(identity)
        (runtime.data / happ_split_dns.SYSTEM_DNS_DEVICES).write_text(digest)
    url = subscription(PILOT, 'bundle')
    windows = 'Happ/4.8.17/Windows/657'
    client = browser(None)
    requests = [(url, windows), (subscription(SECOND, 'bundle'), windows),
                (subscription(PILOT, 'custom'), windows), (url, 'Happ/4.8.17/iOS'),
                (url, 'Happ/4.8.17/Android'), (url, 'other'), (url, 'Happ/4.8.17/macOS')]

    def read():
        results = []
        for path, ua in requests:
            response = client.get(path, headers={'User-Agent': ua})
            assert response.status_code == 200
            results.append((response.get_json(), {k: response.headers.get(k) for k in (
                'tun-type', 'tun-enable', 'custom-tunnel-config', 'socks-auth-mode', 'routing')}))
        return results

    before = read()
    marker = runtime.data / happ_split_dns.WINDOWS_SYSTEM_DNS_DEVICES
    for bad in ('all', digest + '\ninvalid', 'a' * 64):
        marker.write_text(bad)
        assert not happ_split_dns.windows_system_dns_for(device)
    marker.write_bytes((digest + '\n').encode())
    assert not happ_split_dns.windows_system_dns_for({**device, 'safe_internet': True})
    assert not happ_split_dns.windows_system_dns_for({**device, 'happ_subscription_nonce': 'b' * 64})
    after = read()
    assert after[1:] == before[1:]
    profiles, headers = after[0]
    original = before[0][0]
    assert [p['remarks'] for p in profiles] == [p['remarks'] for p in original]
    assert headers['tun-enable'] == '1' and headers['tun-type'] == 'singbox'
    assert headers['socks-auth-mode'] == 'from-json'
    tunnel = json.loads(headers['custom-tunnel-config'])
    tun, = tunnel['inbounds']
    assert tun['type'] == 'tun' and tun['address'] == ['198.18.96.1/32']
    assert tun['auto_route'] and not tun['strict_route'] and 'dns' not in tunnel
    assert tun['route_address'] == ['0.0.0.0/1', '128.0.0.0/1']
    public = ['1.1.1.1/32', '8.8.8.8/32']
    router = tunnel['route']
    assert router['auto_detect_interface'] and router['final'] == 'happ'
    assert router['rules'] == [
        {'action': 'route', 'process_name': ['xray.exe'], 'outbound': 'bypass'},
        {'action': 'route', 'ip_cidr': public, 'outbound': 'happ'},
        {'action': 'route', 'port': 53, 'outbound': 'bypass'},
    ]
    proxy, direct = tunnel['outbounds']
    assert direct == {'type': 'direct', 'tag': 'bypass'}
    for old, profile in zip(original, profiles, strict=True):
        assert 'dns' not in profile
        assert not any(o['tag'] == 'dns-out' for o in profile['outbounds'])
        assert profile['routing']['domainStrategy'] == 'AsIs'
        rules = profile['routing']['rules']
        assert rules[0] == {'type': 'field', 'ip': public, 'outboundTag': 'vpn'}
        assert not any(r.get('port') == '53' or r.get('inboundTag') or r['outboundTag'] == 'dns-out'
                       for r in rules)
        assert [r for r in rules if 'domain' in r] == [
            r for r in old['routing']['rules'] if 'domain' in r]
        assert [o for o in profile['outbounds'] if o['tag'] == 'vpn'] == [
            o for o in old['outbounds'] if o['tag'] == 'vpn']
        sock, = [i for i in profile['inbounds'] if i['protocol'] == 'socks']
        assert sock['listen'] == proxy['server'] == '127.0.0.1'
        assert sock['port'] == proxy['server_port'] and sock['settings']['udp']
        assert sock['sniffing']['routeOnly']
    assert any('domain:listed.example.org' in r.get('domain', ()) and r['outboundTag'] == 'vpn'
               for p in profiles for r in p['routing']['rules'])
    marker.unlink()
    assert read() == before


@pytest.fixture
def windows_dns_bundles(runtime):
    from wg_panel import happ_split_dns

    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org\n192.0.2.0/24', 0)
    owner = wireguard.get_device(PILOT)
    other = wireguard.get_device(SECOND)
    digests = [hashlib.sha256(d['happ_subscription_nonce'].encode('ascii')).hexdigest()
               for d in (owner, other)]
    marker = runtime.data / happ_split_dns.WINDOWS_SYSTEM_DNS_DEVICES
    marker.write_text('\n'.join(digests))
    folder = runtime.data / happ_split_dns.WINDOWS_SPLIT_DNS_DIR
    folder.mkdir()
    path = folder / (digests[0] + '.json')
    url = subscription(PILOT, 'bundle')
    windows = 'Happ/4.8.17/Windows/657'
    client = browser(None)
    cases = [(url, windows), (subscription(SECOND, 'bundle'), windows),
             (subscription(PILOT, 'custom'), windows), (url, 'Happ/4.8.17/iOS'),
             (url, 'Happ/4.8.17/Android'), (url, 'other'), (url, 'Happ/4.8.17/macOS')]

    def read(items):
        results = []
        for endpoint, ua in items:
            response = client.get(endpoint, headers={'User-Agent': ua})
            assert response.status_code == 200 and 'no-store' in response.headers['Cache-Control']
            results.append((response.get_json(), {k: response.headers.get(k) for k in (
                'custom-tunnel-config', 'tun-type', 'tun-enable', 'socks-auth-mode', 'routing')}))
        return results

    return SimpleNamespace(identity=identity, owner=owner, path=path, marker=marker,
                           digests=digests, read=read, cases=cases)


def test_windows_resolves_listed_destinations_again_only_in_smart_mode(windows_dns_bundles):
    env = windows_dns_bundles
    before = env.read(env.cases)
    env.path.write_text('{"mode":"resolve-listed"}')
    after = env.read(env.cases)
    assert after[1:] == before[1:]
    profiles, headers = after[0]
    original, old_headers = before[0]
    assert headers == old_headers and 'dns' not in json.loads(headers['custom-tunnel-config'])
    smart, = [p for p in profiles if 'dns' in p]
    assert 'Умный VPN' in smart['remarks']
    dns = smart.pop('dns')
    assert dns['disableFallback'] and dns['disableCache'] and dns['queryStrategy'] == 'UseIPv4'
    assert not dns['enableParallelQuery']
    assert dns['servers'] == [
        {'address': ip, 'timeoutMs': 950, 'domains': ['domain:listed.example.org'], 'skipFallback': True}
        for ip in ('1.1.1.1', '8.8.8.8')
    ]
    assert smart['routing']['rules'].pop(0) == {
        'type': 'field', 'inboundTag': [dns['tag']], 'network': 'udp,tcp', 'port': '53',
        'ip': ['1.1.1.1/32', '8.8.8.8/32'], 'outboundTag': 'vpn',
    }
    assert smart['routing']['domainStrategy'] == 'AsIs'
    for inbound in smart['inbounds']:
        assert inbound['sniffing']['enabled'] and not inbound['sniffing']['routeOnly']
        inbound['sniffing']['routeOnly'] = True
    old_smart, = [p for p in original if p['remarks'] == smart['remarks']]
    vpn, = [out for out in old_smart['outbounds'] if out['tag'] == 'vpn']
    vpn['targetStrategy'] = 'ForceIPv4'
    assert profiles == original

    env.marker.write_text(env.digests[1])
    disabled = env.read(env.cases[:1])
    env.path.unlink()
    assert env.read(env.cases[:1]) == disabled
    env.marker.write_text(env.digests[0])
    env.path.write_text('{"mode":"resolve-listed"}')
    happ_pilot.save_rules(env.identity, 'changed.example.org', 1)
    updated = env.read(env.cases[:1])[0][0]
    resolvers, = [p['dns'] for p in updated if 'dns' in p]
    assert all(s['domains'] == ['domain:changed.example.org'] for s in resolvers['servers'])
    happ_pilot.save_rules(env.identity, '192.0.2.0/24', 2)
    ip_only = env.read(env.cases[:1])
    env.path.unlink()
    assert ip_only == env.read(env.cases[:1])


def test_windows_smart_dns_keeps_inline_domains_when_geosite_is_active(windows_dns_bundles, monkeypatch):
    from wg_panel import happ_geosite_pilot

    env = windows_dns_bundles
    env.path.write_text('{"mode":"resolve-listed"}')
    expected = env.read(env.cases)

    def compact(device, configs, rules):
        domains = {name for name in rules if name.startswith('domain:')}
        for profile in configs:
            for rule in profile['routing']['rules']:
                if rule.get('outboundTag') == 'vpn' and set(rule.get('domain', ())) == domains:
                    rule['domain'] = [happ_geosite_pilot.CATEGORY]
        return configs, None

    monkeypatch.setattr(happ_geosite_pilot, 'append_profile', compact)
    actual = env.read(env.cases)
    assert actual[0] == expected[0]
    assert actual[3] != expected[3]  # The same subscription on iOS still uses GeoSite.
    env.marker.write_text(env.digests[1])
    profiles, _ = env.read(env.cases[:1])[0]
    assert any(r.get('domain') == [happ_geosite_pilot.CATEGORY]
               for p in profiles for r in p['routing']['rules'])


def test_private_windows_dns_follows_smart_rules_only_for_selected_bundle(windows_dns_bundles):
    from wg_panel import happ_split_dns

    env = windows_dns_bundles
    identity, owner, path, marker = env.identity, env.owner, env.path, env.marker
    digests, read, cases = env.digests, env.read, env.cases
    zones = ['office.test', 'corp.test']
    addresses = ['10.0.0.53', '172.16.0.53']
    policy = {'servers': addresses, 'suffixes': zones}
    before = read(cases)
    path.write_text(json.dumps(policy))
    assert happ_split_dns.windows_split_dns_for({**owner, 'safe_internet': True}) is None
    assert happ_split_dns.windows_split_dns_for({**owner, 'happ_subscription_nonce': 'b' * 64}) is None
    after = read(cases)
    assert after[1:] == before[1:]
    profiles, headers = after[0]
    original, old_headers = before[0]
    tunnel = json.loads(headers.pop('custom-tunnel-config'))
    assert headers == {k: v for k, v in old_headers.items() if k != 'custom-tunnel-config'}
    tun, = tunnel['inbounds']
    assert tun['strict_route'] and tun['address'][0] == '198.18.96.1/30'
    assert tun['route_address'][:2] == ['0.0.0.0/1', '128.0.0.0/1']
    assert '::/0' not in tun['route_address']
    virtual = ['198.18.96.2/32']
    assert tunnel['route']['rules'][:2] == [
        {'action': 'hijack-dns', 'port': 53, 'ip_cidr': virtual},
        {'action': 'reject', 'port': 53, 'ip_cidr': [ip + '/32' for ip in addresses]},
    ]
    dns = tunnel['dns']
    servers = {s['tag']: s for s in dns['servers']}
    work = servers['company']
    assert work['type'] == 'tcp' and work['inet4_bind_address'] == '0.0.0.0'
    assert servers[work['domain_resolver']]['predefined'][work['server']] == addresses
    assert servers['ordinary']['type'] == 'local'
    assert servers['address-query']['server'] + '/32' == virtual[0]
    assert servers['smart']['detour'] == servers['address-query']['detour'] == 'happ'
    assert dns['final'] == 'smart' and servers['smart']['server'] == '1.1.1.1'
    assert dns['rules'] == [
        {'domain_suffix': zones, 'action': 'route', 'server': 'company'},
        {'domain_suffix': ['listed.example.org'], 'invert': True, 'action': 'route', 'server': 'ordinary'},
        {'query_type': ['A', 'AAAA'], 'action': 'route', 'server': 'address-query'},
    ]
    for changed, old in zip(profiles, original, strict=True):
        resolvers = changed.pop('dns')
        assert [s['address'] for s in resolvers['servers']] == ['1.1.1.1', '8.8.8.8']
        assert changed['outbounds'].pop() == {'tag': 'listed-dns', 'protocol': 'dns', 'settings': {}}
        rules = changed['routing']['rules']
        first, second = rules[:2]
        assert first['inboundTag'] == [resolvers['tag']] and first['outboundTag'] == 'vpn'
        assert first['ip'] == ['1.1.1.1/32', '8.8.8.8/32']
        assert first['port'] == second['port'] == '53'
        assert second['ip'] == virtual and second['outboundTag'] == 'listed-dns'
        assert second['inboundTag'] == [i['tag'] for i in changed['inbounds'] if i['protocol'] == 'socks']
        del rules[:2]
        assert changed == old

    path.unlink()
    assert read(cases[:1])[0] == before[0]
    marker.write_text(digests[1])
    disabled = read(cases[:1])
    path.write_text(json.dumps(policy))
    assert read(cases[:1]) == disabled
    marker.write_text(digests[0])
    happ_pilot.save_rules(identity, 'changed.example.org', 1)
    updated = json.loads(read(cases[:1])[0][1]['custom-tunnel-config'])
    assert updated['dns']['rules'][1]['domain_suffix'] == ['changed.example.org']
    happ_pilot.save_rules(identity, '192.0.2.0/24', 2)
    profiles, headers = read(cases[:1])[0]
    dns = json.loads(headers['custom-tunnel-config'])['dns']
    assert dns['final'] == 'ordinary' and len(dns['rules']) == 1
    assert all('dns' not in p for p in profiles)


def test_invalid_private_windows_dns_does_not_replace_a_saved_profile(runtime):
    from wg_panel import happ_split_dns

    owner = wireguard.get_device(PILOT)
    digest = hashlib.sha256(owner['happ_subscription_nonce'].encode('ascii')).hexdigest()
    (runtime.data / happ_split_dns.WINDOWS_SYSTEM_DNS_DEVICES).write_text(digest)
    folder = runtime.data / happ_split_dns.WINDOWS_SPLIT_DNS_DIR
    folder.mkdir()
    path = folder / (digest + '.json')
    for raw in ('{', '[]', ' ' * 4097, '{"suffixes":["office.test"]}',
                '{"mode":"other"}', '{"mode":"resolve-listed","servers":["10.0.0.53"]}'):
        path.write_text(raw)
        with pytest.raises(ValueError, match='Invalid Windows split DNS policy'):
            happ_split_dns.windows_split_dns_for(owner)
    valid = {'servers': ['10.0.0.53'], 'suffixes': ['office.test']}
    for field, variants in {
        'suffixes': [[], ['*'], ['com'], ['*.office.test'], ['1.2.3.4'], ['office.test\nx.test'], [None]],
        'servers': [[], [123], ['1.1.1.1'], ['127.0.0.1'], ['::1'], ['10.0.0.53'] * 2],
    }.items():
        for value in variants:
            path.write_text(json.dumps({**valid, field: value}))
            with pytest.raises(ValueError, match='Invalid Windows split DNS policy'):
                happ_split_dns.windows_split_dns_for(owner)
    response = browser(None).get(subscription(PILOT, 'bundle'), headers={'User-Agent': 'Happ/4.8.17/Windows'})
    assert response.status_code == 503 and 'custom-tunnel-config' not in response.headers
    assert b'office.test' not in response.data


@pytest.mark.parametrize("system_dns", [False, True])
def test_windows_tun_trial_appends_only_to_selected_windows_bundle(runtime, system_dns):
    from wg_panel import happ_split_dns
    from wg_panel.happ_subscription_profiles import WINDOWS_TUN_TRIAL_LABEL

    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    target = subscription(PILOT, 'bundle')
    sibling = subscription(SECOND, 'bundle')
    single_mode = subscription(PILOT, 'custom')
    windows = {'User-Agent': 'Happ/4.8.17/Windows'}
    ios = {'User-Agent': 'Happ/4.8.17/iOS'}
    client = browser(None)
    android = {'User-Agent': 'Happ/3.2.0/Android'}
    cases = [(target, windows), (sibling, windows), (target, ios), (target, android),
             (single_mode, windows)]
    nonce = wireguard.get_device(PILOT)['happ_subscription_nonce']
    digest = hashlib.sha256(nonce.encode('ascii')).hexdigest()
    if system_dns:
        for name in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER):
            (runtime.data / name).write_bytes(b'all')
        (runtime.data / happ_split_dns.RECOVERY_ACCOUNT_MARKER).write_text(identity)
        (runtime.data / happ_split_dns.SYSTEM_DNS_DEVICES).write_text(digest)

    def fetch():
        responses = [client.get(url, headers=headers) for url, headers in cases]
        assert all(response.status_code == 200 for response in responses)
        return responses

    before = fetch()
    if system_dns:
        assert any(p['dns']['servers'][-1] == 'localhost' for p in before[0].get_json())
    marker = runtime.data / happ_split_dns.WINDOWS_TUN_TRIAL
    marker.write_text(digest + '\n', encoding='ascii', newline='\n')
    after = fetch()
    assert [r.data for r in after[1:]] == [r.data for r in before[1:]]
    assert after[0].headers['routing'] == before[0].headers['routing']
    assert after[0].get_json()[:-1] == before[0].get_json()
    trial = after[0].get_json()[-1]
    assert trial['remarks'] == WINDOWS_TUN_TRIAL_LABEL
    assert 'dns' not in trial
    assert not any(out['tag'] == 'dns-out' for out in trial['outbounds'])
    rules = trial['routing']['rules']
    assert rules[0] == {
        'type': 'field', 'ip': ['1.1.1.1/32', '8.8.8.8/32'], 'outboundTag': 'vpn',
    }
    assert not any(rule.get('port') == '53' and 'ip' not in rule for rule in rules)
    assert not any('split-dns-direct' in rule.get('inboundTag', ()) for rule in rules)
    assert any('domain:listed.example.org' in rule.get('domain', ())
               and rule['outboundTag'] == 'vpn' for rule in rules)
    tun, = [inbound for inbound in trial['inbounds'] if inbound['protocol'] == 'tun']
    assert tun['settings']['dns'] == tun['settings']['autoSystemWfpBlockLeak'] == []
    assert tun['settings']['autoSystemRoutingTable'] == ['0.0.0.0/1', '128.0.0.0/1']
    assert tun['sniffing']['routeOnly'] is True
    marker.write_text('all', encoding='ascii')
    assert fetch()[0].data == before[0].data


@pytest.mark.parametrize('platform', ['iOS', 'Android/123', 'Windows', 'macOS', 'Unknown'])
def test_mobile_rollout_matches_xray_only_pilot_and_is_reversible(runtime, monkeypatch, platform):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime
    from wg_panel import happ_split_dns as sd
    from wg_panel.happ_subscription_profiles import QUIC_ACCOUNT_MARKER

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, kind: VLESS if kind == 'vless-reality' else {})
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'listed.example.org', 0)
    for marker in (sd.ACCOUNT_MARKER, sd.IPV4_ACCOUNT_MARKER):
        (runtime.data / marker).write_text('all')
    client = browser(None)
    headers = {'User-Agent': f'Happ/6.7.0/{platform}'}
    urls = [subscription(PILOT, mode) for mode in ('bundle', *happ_pilot.BUNDLE_MODES)]
    urls.append(subscription(FOREIGN, 'bundle'))

    def snapshot():
        results = []
        for url in urls:
            response = client.get(url, headers=headers)
            assert response.status_code == 200
            results.append((response.get_json(), response.headers['routing'], response.headers['tun-type']))
        return results

    original = snapshot()
    markers = (sd.RECOVERY_ACCOUNT_MARKER, sd.DOH_ACCOUNT_MARKER, QUIC_ACCOUNT_MARKER)
    for marker in markers:
        (runtime.data / marker).write_text(identity)
    nonce = wireguard.get_device(PILOT)['happ_subscription_nonce']
    (runtime.data / sd.XRAY_DOH_DEVICES).write_text(hashlib.sha256(nonce.encode('ascii')).hexdigest())
    reference = snapshot()
    for marker in (*markers, sd.XRAY_DOH_DEVICES):
        (runtime.data / marker).unlink()

    rollout = runtime.data / 'happ_mobile_network'
    rollout.write_text('all\n')
    current = snapshot()
    if platform in ('iOS', 'Android/123'):
        assert current[:-1] == reference[:-1] != original[:-1]
        assert current[-1] != original[-1]
        for configs, routing, _tun in current:
            header = json.loads(base64.b64decode(routing.removeprefix('happ://routing/onadd/')))
            assert header['RemoteDNSType'] == header['DomesticDNSType'] == 'DoU'
            for profile in configs if isinstance(configs, list) else [configs]:
                assert all(s['address'].startswith('https://') for s in profile['dns']['servers'])
                assert not any('quic' in rule.get('protocol', []) for rule in profile['routing']['rules'])
    else:
        assert current == original
    rollout.unlink()
    assert snapshot() == original


def test_global_selector_preserves_family_dns_and_requires_an_exact_value(runtime):
    from wg_panel import happ_split_dns

    device = wireguard.get_device(PILOT)
    for name in (happ_split_dns.ACCOUNT_MARKER, happ_split_dns.IPV4_ACCOUNT_MARKER,
                 happ_split_dns.MOBILE_NETWORK_MARKER):
        marker = runtime.data / name
        marker.write_bytes(b'all\n')
        assert happ_split_dns.enabled_for(device, name)
        assert not happ_split_dns.enabled_for({**device, 'safe_internet': True}, name)
        marker.write_bytes(b'all\nextra')
        assert not happ_split_dns.enabled_for(device, name)


def test_xray_dns_trial_affects_only_matching_subscription(runtime, monkeypatch):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime, happ_subscription_profiles

    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, selected: VLESS if selected == 'vless-reality' else {})
    browser_client = browser(None)
    phone = {'User-Agent': 'Happ/6.4.0/ios'}
    windows = {'User-Agent': 'Happ/4.8.11/Windows'}
    target_url = subscription(PILOT, 'bundle')
    sibling_url = subscription(SECOND, 'bundle')
    initial = browser_client.get(target_url)
    windows_initial = browser_client.get(target_url, headers=windows)
    sibling = browser_client.get(sibling_url)
    assert initial.status_code == sibling.status_code == 200
    nonce = wireguard.get_device(PILOT)['happ_subscription_nonce']
    trial = runtime.data / happ_subscription_profiles.XRAY_DNS_TRIAL
    trial.write_text(hashlib.sha256(nonce.encode('ascii')).hexdigest(), encoding='ascii')

    enabled = browser_client.get(target_url, headers=phone)
    assert enabled.status_code == 200
    assert browser_client.get(target_url, headers=windows).data == windows_initial.data
    prefix = 'happ://routing/onadd/'
    before_routing = json.loads(base64.b64decode(initial.headers['routing'].removeprefix(prefix)))
    trial_routing = json.loads(base64.b64decode(enabled.headers['routing'].removeprefix(prefix)))
    assert before_routing['DomainStrategy'] == 'IPIfNonMatch'
    assert trial_routing == {**before_routing, 'DomainStrategy': 'IPOnDemand'}
    notice = base64.b64decode(enabled.headers['announce'].removeprefix('base64:')).decode()
    assert 'Начните с профиля «Системный DNS».' in notice
    assert 'РБ/РФ' not in notice and 'Весь интернет' not in notice
    assert 'Трафик' in notice
    profiles = enabled.get_json()
    assert [profile['remarks'] for profile in profiles] == [
        '🇫🇮 🧠 Умный VPN · ' + variant for variant in (
            'Системный DNS', 'DNS Xray', 'Как в Quattro', 'Системный DNS · без QUIC', 'WireGuard',
        )
    ]
    system, xray, reference, without_quic, wireguard_profile = profiles
    assert all('dns' not in config for config in (system, without_quic, wireguard_profile))
    assert xray['dns']['servers'] == ['1.1.1.1', '8.8.8.8']
    assert xray['routing']['rules'][1] == {
        'type': 'field', 'outboundTag': 'dns-out', 'port': '53', 'network': 'tcp,udp'}
    assert all(p['routing']['domainStrategy'] == 'AsIs'
               for p in (system, xray, without_quic, wireguard_profile))
    assert reference['routing']['domainStrategy'] == 'IPIfNonMatch'
    assert reference['outbounds'][0]['tag'] == 'direct'
    assert reference['dns'] == {'servers': ['8.8.8.8', '1.1.1.1'], 'queryStrategy': 'UseIP'}
    happ_subscription_profiles._replace_dns(xray, None)
    assert {**xray, 'remarks': system['remarks'], 'meta': system['meta']} == system
    assert without_quic['routing']['rules'].pop(0) == {
        'type': 'field', 'protocol': ['quic'], 'outboundTag': 'block',
    }
    assert {**without_quic, 'remarks': system['remarks'], 'meta': system['meta']} == system
    assert wireguard_profile['routing'] == system['routing']
    assert next(o for o in wireguard_profile['outbounds'] if o['tag'] == 'vpn')['protocol'] == 'wireguard'
    assert browser_client.get(sibling_url).data == sibling.data

    trial.write_bytes(trial.read_bytes() + b' dns-xray-first\n')
    xray_first = browser_client.get(target_url, headers=phone)
    assert xray_first.status_code == 200
    _, trial_xray, trial_quattro, trial_no_quic, trial_wireguard = enabled.get_json()
    assert xray_first.get_json() == [trial_xray, trial_no_quic, trial_quattro, trial_wireguard]
    assert xray_first.headers['routing'] == enabled.headers['routing']
    notice = base64.b64decode(xray_first.headers['announce'].removeprefix('base64:')).decode()
    assert 'Начните с профиля «DNS Xray».' in notice
    assert browser_client.get(sibling_url).data == sibling.data
    assert browser_client.get(target_url, headers=windows).data == windows_initial.data

    trial.write_bytes(trial.read_bytes() + b'\n\njunk')
    assert browser_client.get(target_url).data == initial.data
    trial.unlink()
    assert browser_client.get(target_url).data == initial.data


def test_geosite_trial_appends_only_to_selected_subscription_and_advances_revision(runtime, monkeypatch):
    from wg_panel import happ_geosite_pilot as trial

    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'ai.example.org\n192.0.2.0/24', 0)
    export = happ_pilot.exported_bundle

    def synthetic_vless_bundle(*args):
        configs = export(*args)
        for config in configs:
            outbound = next(item for item in config['outbounds'] if item['tag'] == 'vpn')
            outbound.update(protocol='vless', settings={})
        return configs

    monkeypatch.setattr(happ_pilot, 'exported_bundle', synthetic_vless_bundle)
    browser_client = browser(None)
    target = subscription(PILOT, 'bundle')
    sibling = subscription(SECOND, 'bundle')
    before = browser_client.get(target)
    sibling_before = browser_client.get(sibling)
    device = wireguard.get_device(PILOT)
    path = runtime.data / trial.STATE
    asset_id = 'a' * 32
    state = {'device': PILOT, 'nonce_sha256': hashlib.sha256(device['happ_subscription_nonce'].encode()).hexdigest(),
             'asset_id': asset_id, 'phase': 1, 'updated_at': 1795000000}
    path.write_text(json.dumps(state), encoding='utf-8')

    def routing(response):
        return json.loads(base64.b64decode(response.headers['routing'].removeprefix('happ://routing/onadd/')))

    first = browser_client.get(target)
    assert first.status_code == 200
    sample = first.get_json()[-1]
    assert first.get_json()[:-1] == before.get_json()
    assert sample['remarks'] == trial.PROFILE_LABEL
    assert sample['outbounds'] == before.get_json()[0]['outbounds']
    assert any(rule.get('domain') == [trial.CATEGORY] and rule.get('outboundTag') == 'vpn'
               for rule in sample['routing']['rules'])
    assert any(rule.get('ip') == ['192.0.2.0/24'] for rule in sample['routing']['rules'])
    assert routing(first) == {**routing(before), 'LastUpdated': '1795000000',
                              'Geositeurl': f'https://vpn.example.test/happ/assets/geosite.dat?pilot={asset_id}&rev=1'}
    sibling_after = browser_client.get(sibling)
    assert sibling_after.data == sibling_before.data
    assert sibling_after.headers['routing'] == sibling_before.headers['routing']

    second_url = f'/happ/assets/geosite-pilot/{asset_id}/2/geosite.dat'
    assert browser_client.get(second_url).status_code == 404
    (runtime.data / trial.SECOND_ASSET).write_bytes(b'synthetic-geosite-v2')
    path.write_text(json.dumps({**state, 'phase': 2, 'updated_at': state['updated_at'] + 1}), encoding='utf-8')
    second = browser_client.get(target)
    assert second.get_json() == first.get_json()
    assert routing(second)['Name'] == routing(first)['Name']
    assert routing(second)['LastUpdated'] == '1795000001'
    assert routing(second)['Geositeurl'] == 'https://vpn.example.test' + second_url
    assert browser_client.get(second_url).data == b'synthetic-geosite-v2'
    assert browser_client.get(second_url.replace(asset_id, 'b' * 32)).status_code == 404

    geoip_path = runtime.data / trial.GEOIP_ASSET
    geoip_data = b'synthetic-geoip-by-ru'
    digest = hashlib.sha256(geoip_data).hexdigest()
    geoip_url = f'/happ/assets/geoip-by-ru/{digest}/geoip.dat'
    assert browser_client.get(geoip_url).status_code == 404
    geoip_path.write_bytes(geoip_data)
    path.write_text(json.dumps({**state, 'phase': 2, 'updated_at': state['updated_at'] + 2,
                                'geoip_sha256': digest}), encoding='utf-8')
    mirrored = browser_client.get(target)
    assert mirrored.data == second.data
    assert routing(mirrored) == {**routing(second), 'Geoipurl': 'https://vpn.example.test' + geoip_url,
                                 'LastUpdated': '1795000002'}
    mirror_response = browser_client.get(geoip_url)
    assert mirror_response.data == geoip_data
    assert mirror_response.content_type == 'application/octet-stream'
    assert browser_client.get(sibling).headers['routing'] == sibling_before.headers['routing']
    assert browser_client.get(geoip_url.replace(digest, '0' * 64)).status_code == 404
    geoip_path.write_bytes(b'truncated')
    assert browser_client.get(geoip_url).status_code == 404

    proxy_state = {**state, 'phase': 2, 'updated_at': state['updated_at'] + 2,
                   'geoip_sha256': digest, 'github_cdn_via_vpn': True}
    path.write_text(json.dumps(proxy_state), encoding='utf-8')
    routed = browser_client.get(target)
    assert routing(routed) == routing(mirrored)
    for index in (0, 2):
        assert any(rule.get('outboundTag') == 'vpn' and trial.GITHUB_RELEASE_CDN in rule.get('domain', [])
                   for rule in routed.get_json()[index]['routing']['rules'])
    assert routed.get_json()[1] == mirrored.get_json()[1]
    path.write_text(json.dumps({**proxy_state, 'use_github_geoip': True}), encoding='utf-8')
    upstream = browser_client.get(target)
    assert upstream.data == routed.data
    assert routing(upstream)['Geoipurl'] == routing(first)['Geoipurl']
    assert browser_client.get(sibling).headers['routing'] == sibling_before.headers['routing']

    ip_state = {**proxy_state, 'github_cdn_ipv4': ['192.0.2.5', '192.0.2.6']}
    path.write_text(json.dumps(ip_state), encoding='utf-8')
    fallback = browser_client.get(target)
    assert routing(fallback) == routing(mirrored)
    for index in (0, 2):
        assert {'type': 'field', 'ip': ip_state['github_cdn_ipv4'], 'network': 'tcp',
                'port': '443', 'outboundTag': 'vpn'} in fallback.get_json()[index]['routing']['rules']
    assert fallback.get_json()[1] == mirrored.get_json()[1]
    assert browser_client.get(sibling).data == sibling_before.data
    for unsafe in (['192.0.2.0/24'], ['2001:db8::1'], ['192.0.2.5', '192.0.2.5']):
        path.write_text(json.dumps({**ip_state, 'github_cdn_ipv4': unsafe}), encoding='utf-8')
        assert trial.state() is None
    path.write_text(json.dumps(ip_state), encoding='utf-8')

    happ_pilot.rotate_subscription(PILOT)
    current = browser_client.get(subscription(PILOT, 'bundle'))
    assert current.get_json() == before.get_json()
    assert routing(current) == routing(before)


@pytest.mark.parametrize('family', [False, True])
@pytest.mark.family_archive
def test_account_scoped_tcp_dns_bundle_preserves_policy_headers_and_stored_configs(runtime, family):
    if family:
        account_policy.save_account_policies({ADMIN: {'safe_internet_locked': True}})
    before = {path.name: path.read_bytes() for path in runtime.clients.glob('*.conf')}
    identity = core.load_users()[ADMIN]['account_id']
    core.write_json_private(str(runtime.data / 'happ_dns_transport.json'),
                            {'version': 1, 'accounts': {identity: 'tcp'}})
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    bundle = response.get_json()
    resolver = '10.8.0.1' if family else '1.1.1.1'
    expected = ['tcp://10.8.0.1'] if family else ['tcp://1.1.1.1', 'tcp://8.8.8.8']
    assert all(item['dns']['servers'] == expected for item in bundle)
    assert [item['routing']['rules'][-1]['outboundTag'] for item in bundle] == [
        'direct', 'vpn']
    assert all(item['routing']['rules'][0] == {
        'type': 'field', 'inboundTag': ['dns-internal'], 'outboundTag': 'vpn'} for item in bundle)
    routing = json.loads(base64.b64decode(
        response.headers['routing'].removeprefix('happ://routing/onadd/')))
    assert routing['RemoteDNSIP'] == routing['DomesticDNSIP'] == resolver
    assert routing['RemoteDNSType'] == routing['DomesticDNSType'] == 'DoU'
    assert response.headers['profile-update-interval'] == '1'
    assert all(not server.startswith('tcp://') for server in
               browser(None).get(subscription(name=FOREIGN, mode='all')).get_json()['dns']['servers'])
    assert {path.name: path.read_bytes() for path in runtime.clients.glob('*.conf')} == before


@pytest.mark.family_archive
def test_admin_comparison_bundle_has_four_named_modes_and_keeps_other_subscriptions(runtime, monkeypatch, happ_usage_clock):
    from test_happ_transports import VLESS

    from wg_panel import happ_runtime
    traffic.mutate_device_meta(lambda meta: meta[FOREIGN].update(safe_internet=True))
    core.write_json_private(str(runtime.data / 'happ_comparisons.json'), {
        'version': 1, 'devices': {PILOT: {
            'account_id': 'a' * 64,
            'family': {'wg_name': FOREIGN, 'account_id': 'b' * 64}}}})
    core.write_json_private(str(runtime.data / 'happ_dns_transport.json'), {
        'version': 1, 'accounts': {'a' * 64: 'tcp', 'b' * 64: 'tcp'}})
    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS / REALITY', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings', lambda item, transport: {
        **VLESS, 'uuid': ('d4a79772-9db8-4bdc-a146-63fdd4709975' if item['wg_name'] == PILOT
                         else 'd4a79772-9db8-4bdc-a146-63fdd4709976')}
        if transport == 'vless-reality' else {})
    from wg_panel.happ_subscription_usage import record_sample
    usage_history = {}
    for name, upload, download in [(PILOT, 123, 456), (FOREIGN, 7, 8), (SECOND, 10**9, 10**9)]:
        entry = {}
        record_sample(entry, generation='test', upload_bytes=0, download_bytes=0,
                      sampled_at=datetime(2026, 11, 14, tzinfo=UTC))
        record_sample(entry, generation='test', upload_bytes=upload, download_bytes=download,
                      sampled_at=datetime(2026, 11, 14, 1, tzinfo=UTC))
        usage_history[name] = entry
    traffic.save_traffic(usage_history)
    before = {path.name: path.read_bytes() for path in runtime.clients.glob('*.conf')}
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    bundle = response.get_json()
    assert len(bundle) == 4
    assert len({item['remarks'] for item in bundle}) == 4
    assert [item['routing']['rules'][-1]['outboundTag'] for item in bundle] == [
        'vpn', 'vpn', 'direct', 'direct']
    for index, item in enumerate(bundle):
        assert item['dns']['servers'] == (
            ['tcp://10.8.0.1'] if index % 2 == 0 else ['tcp://1.1.1.1', 'tcp://8.8.8.8'])
        assert next(out for out in item['outbounds'] if out['tag'] == 'vpn')['protocol'] == 'vless'
    title = response.headers['profile-title']
    assert title.startswith('base64:')
    assert base64.b64decode(title.removeprefix('base64:')).decode() == 'Kabagun VPN · 🧪 DNS'
    routing = json.loads(base64.b64decode(
        response.headers['routing'].removeprefix('happ://routing/onadd/')))
    assert routing['RemoteDNSIP'] == routing['DomesticDNSIP'] == '10.8.0.1'
    assert set(routing['ProxyIp']) == {'10.8.0.1', '1.1.1.1', '8.8.8.8'}
    assert {'geoip:by', 'geoip:ru'}.isdisjoint(routing['DirectIp'])
    assert response.headers['profile-update-interval'] == '1'
    assert response.headers['subscription-userinfo'] == 'upload=130; download=464; total=0'
    assert '4 профиля' in base64.b64decode(response.headers['announce'].removeprefix('base64:')).decode()
    foreign = browser(None).get(subscription(name=FOREIGN, mode='bundle')).get_json()
    assert [profile['outbounds'][0]['protocol'] for profile in foreign] == ['vless', 'wireguard'] * 2
    assert all('dns' in profile for profile in foreign)
    assert browser(None).get(subscription(mode='all')).get_json()['dns']['servers'] == [
        'tcp://1.1.1.1', 'tcp://8.8.8.8']
    page = browser().get(f'/device/{PILOT}/happ?section=modes', headers={'Accept-Language': 'ru'}).get_data(as_text=True)
    assert t('device_dns_comparison', 'ru') in page
    assert {path.name: path.read_bytes() for path in runtime.clients.glob('*.conf')} == before


@pytest.mark.parametrize('client_dns_only', [False, True])
@pytest.mark.family_archive
def test_comparison_client_dns_opt_in_changes_only_copied_routing_and_sniffing(
        runtime, monkeypatch, client_dns_only):
    from test_happ_transports import VLESS

    from wg_panel import happ_comparison, happ_runtime

    traffic.mutate_device_meta(lambda meta: meta[FOREIGN].update(safe_internet=True))
    binding = {'version': 1, 'devices': {PILOT: {
        'account_id': 'a' * 64,
        'family': {'wg_name': FOREIGN, 'account_id': 'b' * 64}}}}
    path = runtime.data / 'happ_comparisons.json'
    core.write_json_private(str(path), binding)
    core.write_json_private(str(runtime.data / 'happ_dns_transport.json'), {
        'version': 1, 'accounts': {'a' * 64: 'tcp', 'b' * 64: 'tcp'}})
    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS / REALITY', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings', lambda _device, _transport: VLESS)
    monkeypatch.setattr(happ_pilot, 'get_rules', lambda account: (
        1, ['domain:' + account[:1] + '.example.test']))
    users = core.load_users()
    devices = {name: wireguard.get_device(name) for name in (PILOT, FOREIGN)}
    source_configs = {
        (name, mode): happ_pilot.exported_config(
            device, mode, happ_pilot.get_rules(users[device['owner']]['account_id'])[1])
        for name, device in devices.items()
        for mode in happ_pilot.BUNDLE_MODES
    }
    sources_before = copy.deepcopy(source_configs)
    monkeypatch.setattr(happ_pilot, 'exported_config', lambda source, mode, _rules:
                        source_configs[(source['wg_name'], mode)])
    baseline = happ_comparison.export_bundle(devices[PILOT])
    assert len(baseline['configs']) == 4
    assert [item['routing']['rules'][-1]['outboundTag'] for item in baseline['configs']] == [
        'vpn', 'vpn', 'direct', 'direct']
    for index, item in enumerate(baseline['configs']):
        assert item['routing']['domainStrategy'] == 'IPOnDemand'
        assert all(inbound['sniffing']['routeOnly'] is False for inbound in item['inbounds'])
        assert item['dns']['servers'] == (
            ['tcp://10.8.0.1'] if index % 2 == 0 else ['tcp://1.1.1.1', 'tcp://8.8.8.8'])
    binding['devices'][PILOT]['client_dns_only'] = client_dns_only
    core.write_json_private(str(path), binding)
    files_before = {item: item.read_bytes() for directory in (runtime.data, runtime.clients)
                    for item in directory.iterdir() if item.is_file()}
    expected = copy.deepcopy(baseline)
    if client_dns_only:
        for item in expected['configs']:
            item['routing']['domainStrategy'] = 'AsIs'
            for inbound in item['inbounds']:
                inbound['sniffing']['routeOnly'] = True
    assert happ_comparison.export_bundle(devices[PILOT]) == expected
    # Account policy, credentials, resolvers, DNS forwarding and original exports
    # remain byte-for-byte or structurally unchanged outside the copied bundle.
    assert source_configs == sources_before
    assert core.load_users() == users
    assert {name: wireguard.get_device(name) for name in devices} == devices
    assert {item: item.read_bytes() for item in files_before} == files_before
    assert happ_comparison.export_bundle(devices[FOREIGN]) is None
    assert happ_comparison.export_bundle(wireguard.get_device(SECOND)) is None


@pytest.mark.parametrize('flag', [None, 0, 1, 'true', [], {}])
@pytest.mark.parametrize('field', ['client_dns_only', 'reference_control'])
@pytest.mark.family_archive
def test_comparison_flags_require_boolean_before_source_export(runtime, monkeypatch, flag, field):
    from wg_panel import happ_comparison

    core.write_json_private(str(runtime.data / 'happ_comparisons.json'), {
        'version': 1, 'devices': {PILOT: {
            'account_id': 'a' * 64, field: flag,
            'family': {'wg_name': FOREIGN, 'account_id': 'b' * 64}}}})
    monkeypatch.setattr(happ_pilot, 'exported_config', lambda *_args:
                        pytest.fail('invalid flag must fail before source export'))
    with pytest.raises(ValueError, match='^Happ comparison unavailable$'):
        happ_comparison.export_bundle(wireguard.get_device(PILOT))


@pytest.mark.parametrize('enabled', [False, True])
@pytest.mark.family_archive
def test_reference_control_appends_only_ordinary_smart_copy_without_mutation(runtime, monkeypatch, enabled):
    from test_happ_transports import VLESS

    from wg_panel import happ_comparison, happ_runtime

    traffic.mutate_device_meta(lambda meta: meta[FOREIGN].update(safe_internet=True))
    binding = {'version': 1, 'devices': {PILOT: {
        'account_id': 'a' * 64, 'client_dns_only': True,
        'family': {'wg_name': FOREIGN, 'account_id': 'b' * 64}}}}
    path = runtime.data / 'happ_comparisons.json'
    core.write_json_private(str(path), binding)
    core.write_json_private(str(runtime.data / 'happ_dns_transport.json'), {
        'version': 1, 'accounts': {'a' * 64: 'tcp', 'b' * 64: 'tcp'}})
    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': 'vless-reality', 'title': 'VLESS / REALITY', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings', lambda item, _transport: {
        **VLESS, 'uuid': ('d4a79772-9db8-4bdc-a146-63fdd4709975' if item['wg_name'] == PILOT
                         else 'd4a79772-9db8-4bdc-a146-63fdd4709976')})
    monkeypatch.setattr(happ_pilot, 'get_rules', lambda account: (
        1, ['domain:' + account[:1] + '.example.test', '192.0.2.0/24']))
    users = core.load_users()
    devices = {name: wireguard.get_device(name) for name in (PILOT, FOREIGN)}
    source_configs = {
        (name, mode): happ_pilot.exported_config(
            device, mode, happ_pilot.get_rules(users[device['owner']]['account_id'])[1])
        for name, device in devices.items()
        for mode in happ_pilot.BUNDLE_MODES
    }
    sources_before = copy.deepcopy(source_configs)
    monkeypatch.setattr(happ_pilot, 'exported_config', lambda source, mode, _rules:
                        source_configs[(source['wg_name'], mode)])
    baseline = happ_comparison.export_bundle(devices[PILOT])
    binding['devices'][PILOT]['reference_control'] = enabled
    core.write_json_private(str(path), binding)
    files_before = {item: item.read_bytes() for directory in (runtime.data, runtime.clients)
                    for item in directory.iterdir() if item.is_file()}
    result = happ_comparison.export_bundle(devices[PILOT])
    assert json.dumps(result['configs'][:4]) == json.dumps(baseline['configs'])
    assert result['usage_sources'] == baseline['usage_sources']
    if not enabled:
        assert json.dumps(result) == json.dumps(baseline)
    else:
        assert len(result['configs']) == 5
        control = result['configs'][4]
        ordinary_smart = baseline['configs'][3]
        expected = copy.deepcopy(ordinary_smart)
        expected['remarks'] = '🇫🇮 🧪 Контроль · UDP без QUIC'
        expected['meta']['serverDescription'] = (
            'UDP DNS · QUIC отключён')
        expected['dns']['servers'] = ['8.8.8.8', '1.1.1.1']
        del expected['dns']['enableParallelQuery']
        for inbound in expected['inbounds']:
            inbound['tag'] = inbound['protocol'] + '-control-udp'
        dns_out = next(out for out in expected['outbounds'] if out['tag'] == 'dns-out')
        dns_out['settings'].update(rewriteAddress='8.8.8.8', rewriteNetwork='udp')
        block = {'type': 'field', 'protocol': ['quic'], 'outboundTag': 'block'}
        expected['routing']['rules'].insert(3, block)
        assert control == expected
        assert control['routing']['domainStrategy'] == 'AsIs'
        assert all(inbound['sniffing']['routeOnly'] is True for inbound in control['inbounds'])
        assert [inbound['tag'] for inbound in control['inbounds']] == [
            'socks-control-udp', 'http-control-udp']
        assert control['dns']['tag'] == ordinary_smart['dns']['tag'] == 'dns-internal'
        inbound_tags = {inbound['tag'] for inbound in control['inbounds']} | {'dns-internal'}
        assert all(tag in inbound_tags for rule in control['routing']['rules']
                   for tag in rule.get('inboundTag', []))
        assert control['routing']['rules'][:3] == ordinary_smart['routing']['rules'][:3]
        assert control['routing']['rules'][3] == block
        assert control['routing']['rules'][4:] == ordinary_smart['routing']['rules'][3:]
        assert control['outbounds'][0] == ordinary_smart['outbounds'][0]
        assert control['outbounds'][0] != baseline['configs'][2]['outbounds'][0]
        assert control['dns']['servers'] != baseline['configs'][2]['dns']['servers']
        assert control['outbounds'][1] == ordinary_smart['outbounds'][1]
    assert source_configs == sources_before
    assert core.load_users() == users
    assert {name: wireguard.get_device(name) for name in devices} == devices
    assert {item: item.read_bytes() for item in files_before} == files_before
    assert happ_comparison.export_bundle(devices[FOREIGN]) is None
    assert happ_comparison.export_bundle(wireguard.get_device(SECOND)) is None


@pytest.mark.parametrize('client_dns_only', [None, False])
@pytest.mark.family_archive
def test_reference_control_requires_client_dns_only_before_export(runtime, monkeypatch, client_dns_only):
    from wg_panel import happ_comparison

    record = {'account_id': 'a' * 64, 'reference_control': True,
              'family': {'wg_name': FOREIGN, 'account_id': 'b' * 64}}
    if client_dns_only is not None:
        record['client_dns_only'] = client_dns_only
    core.write_json_private(str(runtime.data / 'happ_comparisons.json'), {
        'version': 1, 'devices': {PILOT: record}})
    monkeypatch.setattr(happ_pilot, 'exported_config', lambda *_args:
                        pytest.fail('invalid control must fail before source export'))
    with pytest.raises(ValueError, match='^Happ comparison unavailable$'):
        happ_comparison.export_bundle(wireguard.get_device(PILOT))


def test_normal_bundle_rejects_mixed_dns_and_comparison_rejects_nonadmin(runtime):
    configs = [{'dns': {'servers': ['1.1.1.1']}, 'routing': {'rules': []}},
               {'dns': {'servers': ['10.8.0.1']}, 'routing': {'rules': []}}]
    device = wireguard.get_device(PILOT)
    with pytest.raises(ValueError):
        happ_pilot.routing_header(device, 'bundle', configs)
    with pytest.raises(ValueError):
        happ_pilot.comparison_routing_header({**device, 'owner': 'alice'}, configs * 3)


@pytest.mark.family_archive
def test_protected_bundle_exports_both_modes_with_same_family_dns(runtime):
    account_policy.save_account_policies({ADMIN: {'safe_internet_locked': True}})
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    bundle = response.get_json()
    assert len(bundle) == 2
    for mode,config in zip(happ_pilot.BUNDLE_MODES,bundle,strict=True):
        assert config == browser(None).get(subscription(mode=mode)).get_json()
        assert config['dns']['servers'] == ['10.8.0.1']
        vpn, = [item for item in config['outbounds'] if item['tag'] == 'vpn']
        assert vpn['settings']['remoteDNS'] == ['10.8.0.1']
        assert any(rule.get('port')=='853' and rule['outboundTag']=='block' for rule in config['routing']['rules'])
    assert len({config['outbounds'][0]['settings']['secretKey'] for config in bundle}) == 2
    assert bundle[0]['routing']['rules'][-1]['outboundTag'] == 'direct'
    assert response.headers['profile-update-interval'] == '1'
    routing = json.loads(base64.b64decode(
        response.headers['routing'].removeprefix('happ://routing/onadd/')))
    assert {'geoip:by', 'geoip:ru'}.isdisjoint(routing['DirectIp'])
    assert routing['GlobalProxy'] == 'true'
    assert routing['RemoteDNSIP'] == routing['DomesticDNSIP'] == '10.8.0.1'


@pytest.mark.parametrize('family', [False, True])
@pytest.mark.parametrize('transport,protocol', [('hysteria2','hysteria'),('vless-reality','vless')])
@pytest.mark.family_archive
def test_modern_subscription_delivers_only_selected_transport_for_all_modes(
        runtime, monkeypatch, family, transport, protocol):
    from test_happ_transports import HYS, VLESS

    from wg_panel import happ_runtime
    if family:
        account_policy.save_account_policies({ADMIN: {'safe_internet_locked': True}})
    monkeypatch.setattr(happ_runtime, 'transport_options', lambda _device: [
        {'id': transport, 'title': 'Selected transport', 'available': True}])
    monkeypatch.setattr(happ_runtime, 'client_settings',
                        lambda _device, selected: {'hysteria2': HYS, 'vless-reality': VLESS}.get(selected, {}))
    before = (runtime.clients/f'{PILOT}.conf').read_bytes()
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    bundle = response.get_json()
    if protocol == 'vless':
        assert [next(o['protocol'] for o in p['outbounds'] if o['tag'] == 'vpn')
                for p in bundle] == ['vless', 'wireguard'] * 2
        expected_dns = ['10.8.0.1'] if family else ['8.8.8.8', '1.1.1.1']
        assert all(config['dns']['servers'] == expected_dns for config in bundle)
        bundle = bundle[::2]
    assert len(bundle) == 2 and len({config['remarks'] for config in bundle}) == 2
    for mode, config in zip(happ_pilot.BUNDLE_MODES, bundle, strict=True):
        assert next(o['protocol'] for o in config['outbounds'] if o['tag'] == 'vpn') == protocol
        legacy = browser(None).get(subscription(mode=mode)).get_json()
        assert legacy['dns']['servers'] == (['10.8.0.1'] if family else ['1.1.1.1','8.8.8.8'])
        assert not any(label in legacy['remarks'] for label in ('Hysteria','VLESS','WireGuard'))
        assert browser().get(f'/device/{PILOT}/happ/{mode}/download').get_json() == legacy
        if protocol == 'hysteria':
            assert legacy == config
    assert (runtime.clients/f'{PILOT}.conf').read_bytes() == before
    assert browser().get(f'/device/{PILOT}/happ').status_code == 200
    assert browser().get(f'/device/{PILOT}/happ?transport=wireguard').status_code == 404
    other = 'vless-reality' if transport=='hysteria2' else 'hysteria2'
    assert browser(None).get(subscription()+'?transport='+other).status_code == 404
    assert browser(None).get(subscription()+'?transport='+transport+'&transport='+transport).status_code == 404


def test_preview_mode_does_not_change_bundle_import_or_advertise_retired_modes(runtime):
    admin = browser()
    url = 'https://vpn.example.test' + subscription(mode='bundle')
    for mode in happ_pilot.BUNDLE_MODES:
        page = admin.get(f'/device/{PILOT}/happ?mode={mode}').get_data(as_text=True)
        assert url in page and f'happ://add/{url}' in page
        assert f'/device/{PILOT}/happ/bundle/download' in page
        assert 'value="by-direct"' not in page and 'value="ru-direct"' not in page


def test_bundle_token_rotation_revokes_all_presets_without_replacing_peer(runtime):
    old = subscription(mode='bundle')
    before = (runtime.clients / f'{PILOT}.conf').read_bytes()
    assert browser(None).get(old).status_code == 200
    assert browser().post(f'/device/{PILOT}/happ/rotate',
                          data={'csrf_token': CSRF, 'mode': 'custom'}).status_code == 303
    assert browser(None).get(old).status_code == 404
    assert browser(None).get(subscription(mode='bundle')).status_code == 200
    assert (runtime.clients / f'{PILOT}.conf').read_bytes() == before


SHARED_SOURCE = 'https://raw.githubusercontent.com/example/policy/main/routing-domains.txt'


def enable_shared_rules(runtime, monkeypatch, text=b'shared.example.org\nsecond.example.org\n'):
    happ_shared_rules.sync(runtime.data, SHARED_SOURCE,
                           fetch=lambda *_args, **_kwargs: text, now=datetime.now(UTC))
    monkeypatch.setitem(app.config, 'HAPP_RULES_URL', SHARED_SOURCE)


def test_shared_list_is_exported_for_all_pilots_and_cannot_be_edited_per_account(runtime, monkeypatch):
    identity = core.load_users()[ADMIN]['account_id']
    happ_pilot.save_rules(identity, 'old-private.example.org', 0)
    original = (runtime.data / 'happ_rules.json').read_bytes()
    enable_shared_rules(runtime, monkeypatch)
    for device in (PILOT, FOREIGN):
        response = browser(None).get(subscription(name=device, mode='bundle'))
        assert response.status_code == 200
        for config in response.get_json():
            domains = [rule.get('domain', []) for rule in config['routing']['rules']]
            assert ['domain:second.example.org', 'domain:shared.example.org'] in domains
            assert not any('domain:old-private.example.org' in group for group in domains)
    assert browser().post('/account/happ-rules', data=rules_form()).status_code == 403
    with pytest.raises(ValueError):
        happ_pilot.save_rules(identity, 'different.example.org', 1)
    page = browser().get(f'/device/{PILOT}/happ?section=modes').get_data(as_text=True)
    assert 'name="rules"' not in page
    assert 'https://github.com/example/policy/blob/main/routing-domains.txt' in page
    assert (runtime.data / 'happ_rules.json').read_bytes() == original
    assert happ_pilot.shared_rules_context()['shared_rules_status'] == 'current'


@pytest.mark.parametrize('state', ['missing', 'corrupt', 'wrong_source'])
def test_unusable_shared_cache_never_falls_back_to_personal_or_empty_rules(runtime, monkeypatch, state):
    enable_shared_rules(runtime, monkeypatch)
    cache = runtime.data / 'happ_shared_rules.json'
    if state == 'missing':
        cache.unlink()
    elif state == 'corrupt':
        cache.write_text('{broken')
    else:
        monkeypatch.setitem(app.config, 'HAPP_RULES_URL', SHARED_SOURCE.replace('main/', 'other/'))
    assert browser(None).get(subscription(mode='bundle')).status_code == 503
    assert browser().get(f'/device/{PILOT}/happ').status_code == 503
    assert browser('alice').get(f'/device/{CLASSIC}/download').status_code == 200


def test_failed_refresh_retains_shared_routes_and_shows_delayed_status(runtime, monkeypatch):
    enable_shared_rules(runtime, monkeypatch)
    before = browser(None).get(subscription(mode='bundle')).get_json()
    def failed(*_args, **_kwargs):
        raise OSError('synthetic failure')
    happ_shared_rules.sync(runtime.data, SHARED_SOURCE, fetch=failed, now=datetime.now(UTC))
    assert browser(None).get(subscription(mode='bundle')).get_json() == before
    assert happ_pilot.shared_rules_context()['shared_rules_status'] == 'delayed'


def test_old_successful_shared_check_is_marked_delayed_without_losing_rules(runtime, monkeypatch):
    happ_shared_rules.sync(runtime.data, SHARED_SOURCE,
                           fetch=lambda *_args, **_kwargs: b'shared.example.org\n',
                           now=datetime.now(UTC) - timedelta(minutes=16))
    monkeypatch.setitem(app.config, 'HAPP_RULES_URL', SHARED_SOURCE)
    assert happ_pilot.shared_rules_context()['shared_rules_status'] == 'delayed'
    assert browser(None).get(subscription(mode='bundle')).status_code == 200


def test_shared_gets_preserve_cached_list_account_state_and_wireguard(runtime, monkeypatch):
    enable_shared_rules(runtime, monkeypatch)
    files = [*runtime.clients.glob('*.conf'), *runtime.data.glob('*.json')]
    before = {str(path): path.read_bytes() for path in files}
    for path in (f'/device/{PILOT}/happ', f'/device/{PILOT}/happ/bundle/download',
                 subscription(mode='bundle')):
        assert browser().get(path).status_code == 200
    assert {str(path): path.read_bytes() for path in files} == before


@pytest.mark.parametrize("token", ["x" * 43, "short", "z" * 100, "é" * 43])
def test_wrong_or_malformed_subscription_credentials_fail_closed(runtime, token):
    assert browser(None).get(subscription(token=token)).status_code == 404


@pytest.mark.parametrize("mode", MODES[1:])
@pytest.mark.family_archive
def test_protected_device_allows_split_modes_without_downgrading_dns_policy(runtime, mode):
    account_policy.save_account_policies({ADMIN: {"safe_internet_locked": True}})
    before = account_policy.load_account_policies()
    for response in (browser().get(f"/device/{PILOT}/happ/{mode}/download"),
                     browser(None).get(subscription(mode=mode))):
        assert response.status_code == 200
        config = response.get_json()
        assert config['dns']['servers'] == ['10.8.0.1']
        assert config['outbounds'][0]['settings']['remoteDNS'] == ['10.8.0.1']
    assert browser(None).get(subscription(mode="all")).status_code == 200
    assert account_policy.load_account_policies() == before


def test_subscription_rotation_requires_csrf_and_revokes_old_link_only(runtime):
    admin = browser()
    old = subscription()
    original_config = (runtime.clients / f"{PILOT}.conf").read_bytes()
    nonce = traffic.load_device_meta()[PILOT]["happ_subscription_nonce"]
    url = f"/device/{PILOT}/happ/rotate"
    assert admin.get(url).status_code == 405
    assert admin.post(url, data={"mode": "custom"}).status_code == 400
    assert traffic.load_device_meta()[PILOT]["happ_subscription_nonce"] == nonce
    assert browser(None).get(old).status_code == 200
    assert admin.post(url, data={"csrf_token": CSRF, "mode": "custom"}).status_code == 303
    assert browser(None).get(old).status_code == 404
    assert browser(None).get(subscription()).status_code == 200
    assert (runtime.clients / f"{PILOT}.conf").read_bytes() == original_config


@pytest.mark.parametrize("mode", ["custom", "bundle"])
@pytest.mark.parametrize("change", ["paused", "pause_pending", "unapproved", "revoking",
                                   "demoted", "account_deleted", "account_recreated",
                                   "device_revoked", "device_deleted", "config_deleted"])
def test_public_subscription_obeys_live_account_and_device_lifecycle(runtime, change, mode):
    path = subscription(mode=mode)
    assert browser(None).get(path).status_code == 200
    if change in {"paused", "pause_pending", "revoking"}:
        core.mutate_users(lambda users: users[ADMIN].update({change: True}))
    elif change == "unapproved":
        core.mutate_users(lambda users: users[ADMIN].update(approved=False))
    elif change == "demoted":
        core.mutate_users(lambda users: users[ADMIN].update(role="user"))
    elif change == "account_deleted":
        core.mutate_users(lambda users: users.pop(ADMIN))
    elif change == "account_recreated":
        core.mutate_users(lambda users: users[ADMIN].update(account_id="d" * 64))
    elif change == "device_revoked":
        traffic.mutate_device_meta(lambda meta: meta[PILOT].update(revoked=True))
    elif change == "device_deleted":
        traffic.mutate_device_meta(lambda meta: meta.pop(PILOT))
    else:
        (runtime.clients / f"{PILOT}.conf").unlink()
    assert browser(None).get(path).status_code == 404


def test_gets_preserve_raw_wireguard_files_metadata_users_and_permanent_policy(runtime):
    admin = browser()
    paths = [*runtime.clients.glob("*.conf"), runtime.data / "device_meta.json",
             runtime.data / "users.json", runtime.data / "account_policy.json", runtime.target]
    before = {path: path.read_bytes() for path in paths}
    for path in ("/admin/happ-pilot", f"/device/{PILOT}/happ", "/dashboard", "/add",
                 f"/device/{PILOT}/happ/custom/download", subscription(),
                 f"/device/{PILOT}/happ/bundle/download", subscription(mode="bundle")):
        assert admin.get(path).status_code == 200
    classic = browser("alice").get(f"/device/{CLASSIC}/download")
    assert classic.status_code == 200
    assert classic.get_data() == before[runtime.clients / f"{CLASSIC}.conf"]
    assert b"DNS = 1.1.1.1, 8.8.8.8" in classic.get_data()
    assert admin.get(f"/device/{PILOT}/download").get_data() == before[
        runtime.clients / f"{PILOT}.conf"
    ]
    assert {path: path.read_bytes() for path in paths} == before
    assert admin.get(f"/device/{PILOT}").location.endswith(f"/device/{PILOT}/happ")


def test_rules_save_is_csrf_checked_canonical_and_shared_by_account_identity(runtime):
    admin = browser()
    identity = core.load_users()[ADMIN]["account_id"]
    assert admin.post("/account/happ-rules", data=rules_form(csrf_token="bad")).status_code == 400
    assert happ_pilot.get_rules(identity) == (0, [])
    saved = admin.post("/account/happ-rules", data=rules_form())
    assert saved.status_code == 303
    assert saved.location == f"/device/{PILOT}/happ?mode=custom&section=settings"
    assert happ_pilot.get_rules(identity) == (1, ["domain:example.org", "192.0.2.0/24"])
    for url in (saved.location, f"/device/{SECOND}/happ?section=modes"):
        page = admin.get(url).get_data(as_text=True)
        assert "domain:example.org" in page and 'name="revision" value="1"' in page
    foreign = browser(OTHER).get(saved.location).get_data(as_text=True)
    assert "domain:example.org" in foreign and 'action="/account/happ-rules"' not in foreign
    other_identity = core.load_users()[OTHER]["account_id"]
    assert happ_pilot.get_rules(other_identity) == (0, [])
    core.mutate_users(lambda users: users[ADMIN].update(account_id="d" * 64))
    assert happ_pilot.get_rules("d" * 64) == (0, [])
    assert browser().post("/account/happ-rules", data=rules_form(rules="new.example")).status_code == 303
    assert happ_pilot.get_rules("d" * 64) == (1, ["domain:new.example"])
    assert happ_pilot.get_rules(identity) == (1, ["domain:example.org", "192.0.2.0/24"])


@pytest.mark.parametrize("change", ["stale", "invalid_rule", "script", "bad_revision",
                                   "duplicate_revision", "duplicate_rules", "foreign_target"])
def test_failed_rules_updates_never_overwrite_current_owner_list(runtime, change):
    admin = browser()
    identity = core.load_users()[ADMIN]["account_id"]
    assert admin.post("/account/happ-rules", data=rules_form()).status_code == 303
    before = (runtime.data / "happ_rules.json").read_bytes()
    form = MultiDict(rules_form(revision="1", rules="replacement.example"))
    if change == "stale":
        form["revision"] = "0"
    elif change == "invalid_rule":
        form["rules"] = "regexp:.*"
    elif change == "script":
        form["rules"] = "<script>synthetic()</script>"
    elif change == "bad_revision":
        form["revision"] = "-1"
    elif change == "duplicate_revision":
        form.add("revision", "1")
    elif change == "duplicate_rules":
        form.add("rules", "second.example")
    else:
        form["wg_name"] = FOREIGN
    response = admin.post("/account/happ-rules", data=form)
    assert response.status_code == (404 if change == "foreign_target" else 303)
    assert (runtime.data / "happ_rules.json").read_bytes() == before
    assert happ_pilot.get_rules(identity)[0] == 1
    if change == "script":
        page = admin.get(response.location).get_data(as_text=True)
        assert "<script>synthetic()</script>" not in page


def test_device_label_is_escaped_in_happ_page_and_json_stays_collapsed(runtime):
    label = "test <script>synthetic()</script>"
    traffic.mutate_device_meta(lambda meta: meta[PILOT].update(device=label))
    client = browser()
    path = f"/device/{PILOT}/happ"
    for suffix in ("", "?section=modes", "?section=settings", "?mode=custom&preview=1"):
        body = client.get(path + suffix).get_data(as_text=True)
        assert "test &lt;script&gt;synthetic()&lt;/script&gt;" in body
        assert "<script>synthetic()</script>" not in body
        preview = suffix.endswith("preview=1")
        assert ('id="happ-config-block"' in body) is preview
    page = DashboardHTML(client.get(path + "?section=modes").get_data(as_text=True))
    assert not any(node["attrs"].get("id") == "profile-file" for node in page.nodes)


@pytest.mark.parametrize("target_state", ["missing", "invalid"])
@pytest.mark.family_archive
def test_missing_or_invalid_central_dns_fails_closed_without_affecting_classic_download(
    runtime, target_state,
):
    account_policy.save_account_policies({ADMIN: {'safe_internet_locked': True}})
    path = subscription(mode='all')
    before = {file.name: file.read_bytes() for file in runtime.clients.glob("*.conf")}
    if target_state == "missing":
        runtime.target.unlink()
    else:
        runtime.target.write_text("invalid-target\n", encoding="ascii")
    for url in (f"/device/{PILOT}/happ", f"/device/{PILOT}/happ/all/download", path):
        response = browser().get(url)
        assert response.status_code == 503
        assert response.mimetype != "application/json"
        assert "routing" not in response.headers
        assert PRIVATE not in response.get_data(as_text=True)
    assert browser("alice").get(f"/device/{CLASSIC}/download").status_code == 200
    assert {name: (runtime.clients / name).read_bytes() for name in before} == before


def test_ordinary_happ_export_does_not_depend_on_family_resolver(runtime):
    runtime.target.unlink()
    before = {file.name:file.read_bytes() for file in runtime.clients.glob('*.conf')}
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200
    assert all(item['dns']['servers'] == ['1.1.1.1','8.8.8.8'] for item in response.get_json())
    assert wireguard._safe_dns_ips(traffic.load_device_meta()) == []
    assert {name:(runtime.clients/name).read_bytes() for name in before} == before


def test_corrupted_rule_storage_fails_closed_on_private_and_public_exports(runtime):
    path = subscription()
    (runtime.data / "happ_rules.json").write_text('{"version":1,"accounts":"invalid"}')
    for url in (f"/device/{PILOT}/happ", f"/device/{PILOT}/happ/custom/download", path):
        response = browser().get(url)
        assert response.status_code == 503
        assert response.mimetype != "application/json"
        assert PRIVATE not in response.get_data(as_text=True)


def test_classic_or_ordinary_owner_device_is_not_a_pilot_export(runtime):
    assert browser().get(f"/device/{CLASSIC}/happ").status_code == 404
    traffic.mutate_device_meta(lambda meta: meta[CLASSIC].update(
        happ_pilot=True, happ_subscription_nonce="f" * 64,
    ))
    assert browser().get(f"/device/{CLASSIC}/happ/all/download").status_code == 404
    assert browser(None).get(subscription(CLASSIC)).status_code == 404


def test_forged_happ_choice_is_denied_but_classic_creation_remains_available(runtime, monkeypatch):
    calls = []
    monkeypatch.setattr(wireguard, "create_device", lambda *_args: pytest.fail("forged pilot"))
    monkeypatch.setattr(device_routes, "create_device",
                        lambda owner, name: calls.append((owner, name)) or (True, "classic-new", ""))
    alice = browser("alice")
    response = alice.post("/add", data={"csrf_token": CSRF, "device": "new", "client_app": "happ"})
    assert response.status_code == 403 and not calls
    response = alice.post("/add", data={"csrf_token": CSRF, "device": "new"})
    assert response.status_code == 302 and response.location.endswith("/device/classic-new")
    assert calls == [("alice", "new")]


@pytest.mark.parametrize("path", ["/admin/happ-pilot", "/add"])
@pytest.mark.family_archive
def test_creating_fresh_pilot_marks_only_new_device_and_preserves_existing_profiles(
    runtime, monkeypatch, path,
):
    before = {file.name: file.read_bytes() for file in runtime.clients.glob("*.conf")}
    calls = []
    reconciled = []

    def create(owner, name, *, happ=False):
        assert happ is True
        calls.append((owner, name))
        wg_name = f"u{len(owner)}-{owner}-{name}"
        (runtime.clients / f"{wg_name}.conf").write_text(config("10.0.0.20"), encoding="utf-8")
        traffic.set_device_meta(wg_name, owner, name)
        return True, wg_name, ""

    monkeypatch.setattr(wireguard, "create_device", create)
    monkeypatch.setattr(happ_peers, 'ensure_mode_peers', lambda name: {'all': name})
    monkeypatch.setattr(wireguard, "_sync_safe_dns",
                        lambda ips, **_kwargs: reconciled.append(tuple(ips)) or tuple(ips))
    monkeypatch.setattr(device_routes, "create_device",
                        lambda *_args: pytest.fail("pilot must not call classic route creator"))
    admin = browser()
    form = {"csrf_token": CSRF, "device": "fresh", "client_app": "happ"}
    assert admin.post(path, data={**form, "csrf_token": "bad"}).status_code == 400
    assert not calls
    response = admin.post(path, data=form)
    assert response.status_code in {302, 303}
    name = "u10-pilotadmin-fresh"
    assert response.location.endswith(f"/device/{name}/happ")
    assert calls == [(ADMIN, "fresh")]
    item = traffic.load_device_meta()[name]
    assert item["happ_pilot"] is True
    assert re.fullmatch(r"[0-9a-f]{64}", item["happ_subscription_nonce"])
    assert reconciled == [()]
    assert {name: (runtime.clients / name).read_bytes() for name in before} == before


@pytest.mark.parametrize("device_name", ["pilot", "router"])
def test_existing_or_router_profile_cannot_be_adopted_as_pilot(runtime, monkeypatch, device_name):
    paths = [*runtime.clients.glob("*.conf"), runtime.data / "device_meta.json"]
    before = {path: path.read_bytes() for path in paths}
    monkeypatch.setattr(wireguard, "create_device",
                        lambda *_args: pytest.fail("existing identity must not be reprovisioned"))
    response = browser().post("/admin/happ-pilot", data={"csrf_token": CSRF, "device": device_name})
    assert response.status_code == 303
    assert {path: path.read_bytes() for path in paths} == before


@pytest.mark.parametrize("name", ["../router", "bad name", "x" * 65, "__"])
def test_invalid_pilot_names_cannot_reach_provisioning(runtime, monkeypatch, name):
    before = traffic.load_device_meta()
    monkeypatch.setattr(wireguard, "create_device",
                        lambda *_args: pytest.fail("invalid name reached provisioning"))
    response = browser().post("/admin/happ-pilot", data={"csrf_token": CSRF, "device": name})
    assert response.status_code == 303
    assert traffic.load_device_meta() == before


def test_protected_router_and_registered_infrastructure_are_never_exported(runtime, monkeypatch):
    traffic.mutate_device_meta(lambda meta: meta[ROUTER].update(
        happ_pilot=True, happ_subscription_nonce="f" * 64,
    ))
    assert browser().get(f"/device/{ROUTER}/happ").status_code == 404
    assert browser(None).get(subscription(ROUTER)).status_code == 404
    directory = runtime.wg / "infrastructure"
    directory.mkdir(mode=0o700)
    source = config("10.0.0.50").encode()
    profile = directory / "opaque-router.conf"
    profile.write_bytes(source)
    profile.chmod(0o600)
    monkeypatch.setattr(infrastructure, "_public_key", lambda _key: PUBLIC)
    core.write_json_private(str(runtime.data / "infrastructure_peers.json"), {
        "version": 1, "peers": {"opaque-router": {
            "kind": "router", "label": "synthetic-router", "public_key": PUBLIC,
            "ipv4": "10.0.0.50", "config_sha256": hashlib.sha256(source).hexdigest(),
        }},
    })
    before = profile.read_bytes()
    assert browser().get("/device/opaque-router/happ").status_code == 404
    assert browser().get("/device/opaque-router/happ/all/download").status_code == 404
    assert browser(None).get("/happ/sub/opaque-router/" + "x" * 43 + "/all").status_code == 404
    assert profile.read_bytes() == before


def test_public_subscription_is_rate_limited_and_recovers_after_window(runtime):
    client = browser(None)
    invalid = subscription(token="x" * 43)
    for _ in range(60):
        assert client.get(invalid).status_code == 404
    response = client.get(subscription())
    assert response.status_code == 429 and int(response.headers["Retry-After"]) > 0
    assert client.get(subscription(), environ_base={"REMOTE_ADDR": "198.51.100.20"}).status_code == 200
    runtime.clock[0] += 61
    assert client.get(subscription()).status_code == 200


@pytest.mark.family_archive
def test_happ_marker_alone_does_not_enable_family_dns_redirect_or_lock_account(runtime):
    selected = set(wireguard._safe_dns_ips(traffic.load_device_meta()))
    assert selected == set()
    assert account_policy.load_account_policies() == {}
    assert wireguard.get_device(PILOT)["safe_internet"] is False
    assert wireguard.get_device(CLASSIC)["safe_internet"] is False
    traffic.mutate_device_meta(lambda meta: meta[PILOT].update(safe_internet=True))
    assert set(wireguard._safe_dns_ips(traffic.load_device_meta())) == {'10.0.0.2','10.0.0.100','10.0.0.101'}
    account_policy.save_account_policies({ADMIN: {'safe_internet_locked': True}})
    assert set(wireguard._safe_dns_ips(traffic.load_device_meta())) == {
        '10.0.0.2', '10.0.0.3', '10.0.0.6', *(f'10.0.0.{value}' for value in range(100,104)),
    }


def test_failed_pilot_dns_reconciliation_cannot_leave_exportable_new_peer(runtime, monkeypatch):
    name = "u10-pilotadmin-fresh"

    def create(owner, label, *, happ=False):
        assert happ is True
        (runtime.clients / f"{name}.conf").write_text(config("10.0.0.20"), encoding="utf-8")
        traffic.set_device_meta(name, owner, label)
        return True, name, ""

    def unavailable(**_kwargs):
        raise SafeDnsEnforcementError("synthetic DNS helper failure")

    def remove(wg_name):
        assert wg_name == name
        (runtime.clients / f"{name}.conf").unlink()
        traffic.mutate_device_meta(lambda meta: meta.pop(name))
        return True

    monkeypatch.setattr(wireguard, "create_device", create)
    monkeypatch.setattr(wireguard, "reconcile_safe_dns", unavailable)
    monkeypatch.setattr(wireguard, "delete_device", remove)
    response = browser().post("/admin/happ-pilot", data={"csrf_token": CSRF, "device": "fresh"})
    assert response.status_code in {303, 503}
    assert name not in traffic.load_device_meta()
    assert not (runtime.clients / f"{name}.conf").exists()


def test_access_log_redacts_subscription_device_and_credential(runtime, caplog):
    path = subscription()
    token = path.split("/")[-2]
    with caplog.at_level(logging.INFO, logger="werkzeug"):
        logging.getLogger("werkzeug").info('"GET %s HTTP/1.1" 200', path)
    assert "/happ/sub/[redacted]" in caplog.text
    assert token not in caplog.text and PILOT not in caplog.text


def test_rollout_allows_approved_owner_and_preserves_classic_export(runtime, monkeypatch):
    def transfer(meta):
        for name in runtime.mappings[PILOT].values():
            meta[name]['owner'] = 'alice'
    traffic.mutate_device_meta(transfer)
    classic = (runtime.clients / f'{CLASSIC}.conf').read_bytes()
    owner = browser('alice')
    assert owner.get(f'/device/{PILOT}/happ').status_code == 404
    monkeypatch.setitem(app.config, 'HAPP_ROLLOUT_ENABLED', True)
    assert owner.get(f'/device/{PILOT}/happ').status_code == 200
    assert owner.get(f'/device/{PILOT}').location.endswith(f'/device/{PILOT}/happ')
    response = browser(None).get(subscription(mode='bundle'))
    assert response.status_code == 200 and len(response.get_json()) == 2
    assert owner.get(f'/device/{CLASSIC}/download').data == classic
    core.mutate_users(lambda users: users['alice'].update(paused=True))
    assert browser(None).get(subscription(mode='bundle')).status_code == 404


@pytest.mark.family_archive
def test_family_owner_rollout_exports_two_modes_with_account_dns(runtime, monkeypatch):
    monkeypatch.setitem(app.config, 'HAPP_ROLLOUT_ENABLED', True)
    account_policy.save_account_policies({ADMIN: {'safe_internet_locked': True}})
    bundle = browser(None).get(subscription(mode='bundle'))
    assert bundle.status_code == 200 and len(bundle.get_json()) == 2
    assert all(config['dns']['servers']==['10.8.0.1'] for config in bundle.get_json())
    assert browser(None).get(subscription(mode='custom')).status_code == 200


def test_internal_transports_cannot_be_opened_downloaded_or_deleted_in_panel(runtime):
    for child in list(runtime.mappings[PILOT].values())[1:]:
        for path in (f'/device/{child}', f'/device/{child}/download',
                     f'/device/{child}/happ', f'/device/{child}/delete/confirm'):
            response = browser().get(path)
            assert response.status_code in {302, 403, 404}
            assert PRIVATE not in response.get_data(as_text=True)
        assert browser().post(f'/device/{child}/delete', data={'csrf_token': CSRF}).status_code == 302


@pytest.mark.parametrize('family',[False,True])
def test_unprepared_bundle_get_fails_without_provisioning_and_full_tunnel_stays_available(
    runtime, monkeypatch, family,
):
    if family:
        account_policy.save_account_policies({ADMIN:{'safe_internet_locked':True}})
    def unavailable(_parent):
        raise ValueError('unavailable')
    monkeypatch.setattr(happ_peers, 'mode_mapping', unavailable)
    paths = [*runtime.clients.glob('*.conf'), runtime.data / 'device_meta.json']
    before = {path: path.read_bytes() for path in paths}
    assert browser(None).get(subscription(mode='bundle')).status_code == 503
    assert browser(None).get(subscription(mode='custom')).status_code == 503
    assert browser(None).get(subscription(mode='all')).status_code == 200
    assert {path: path.read_bytes() for path in paths} == before
