"""The mobile shell retains account permissions and existing ordinary routes."""
# Imported shared pytest fixtures intentionally shadow test arguments.
# ruff: noqa: F811
import pytest
from flask import session
from test_add_device_ui import enable_member, runtime  # noqa: F401
from test_dashboard import DashboardHTML

from wg_panel import app, core, happ_shared_rules
from wg_panel.i18n import t
from wg_panel.ui import render_page


def page(username, path='/dashboard', lang='ru'):
    with app.test_request_context(path):
        user = core.load_users()[username]
        session.update(user=username, account_id=user['account_id'], session_version=1,
                       _csrf_token='synthetic-mobile-csrf')
        return DashboardHTML(render_page('base.html', 'ui_devices', lang=lang))


@pytest.mark.parametrize(('username', 'available', 'managed', 'requests_path'), [
    ('alice', True, True, '/happ/requests'),
    ('alice', True, False, None),
    ('alice', False, True, None),
    ('operator', True, True, '/admin/happ-rules'),
    ('operator', True, False, None),
])
def test_dock_only_advertises_available_requests(runtime, monkeypatch, username, available,
                                               managed, requests_path):
    if available:
        enable_member(runtime)
    monkeypatch.setattr(happ_shared_rules, 'managed_mode', lambda: managed)
    document = page(username)
    dock, = document.with_class('mobile-dock')
    links = [node for node in document.within(dock) if node['tag'] == 'a'
             and 'mobile-dock-link' in node['attrs'].get('class', '').split()]
    paths = {node['attrs']['href'] for node in links}
    assert {'/dashboard', '/add'} <= paths
    if requests_path:
        assert paths == {'/dashboard', '/add', requests_path}
        assert not document.with_class('mobile-dock-more')
        request, = [node for node in links if node['attrs']['href'] == requests_path]
        text_key = 'mobile_rules' if username == 'operator' else 'smart_request_short'
        assert request['text'] == t(text_key, 'ru')
    else:
        assert paths == {'/dashboard', '/add'}
        assert not document.with_class('mobile-dock-more')
    assert document.with_class('mobile-dock-add')[0]['text'] == 'Добавить устройство'
    account, = document.with_class('mobile-account-panel')
    assert paths.isdisjoint(node['attrs']['href'] for node in document.within(account) if node['tag'] == 'a')
    mobile_links = [node['attrs']['href'] for node in document.within(
        document.with_class('mobile-header')[0]) if node['tag'] == 'a']
    assert any(path.startswith('/admin') for path in mobile_links) is (username == 'operator')


def test_paused_account_keeps_devices_and_menu_without_add_action(runtime):
    core.mutate_users(lambda users: users['alice'].update(paused=True))
    document = page('alice')
    dock, = document.with_class('mobile-dock')
    assert 'is-paused' in dock['attrs']['class'].split()
    assert not any(node['attrs'].get('href') == '/add' for node in document.within(dock))
    sample, = document.with_class('mobile-dock-add')
    assert 'hidden' in sample['attrs']
    assert sample['attrs'].get('data-tour-fallback') == 'add'
    assert sample['attrs'].get('href') == '/tour/example?screen=choose'
    assert not any(node['tag'] == 'a' and node['attrs'].get('href') == '/add'
                   for node in document.within(document.with_class('mobile-header')[0]))


def test_mobile_logout_submits_the_existing_csrf_form_and_marks_current_route(runtime):
    document = page('alice', '/add')
    form, = [node for node in document.nodes if node['attrs'].get('id') == 'logout-form']
    assert form['tag'] == 'form' and form['attrs']['method'] == 'post'
    assert form['attrs']['action'] == '/logout'
    assert any(node['attrs'].get('name') == 'csrf_token' for node in document.within(form))
    buttons = [node for node in document.nodes if node['attrs'].get('form') == 'logout-form']
    assert buttons and all(node['tag'] == 'button' and node['attrs']['type'] == 'submit'
                           for node in buttons)
    add, = document.with_class('mobile-dock-add')
    assert add['attrs']['aria-current'] == 'page'
    assert not any(node['attrs'].get('href') == '/logout' for node in document.nodes)


def test_auth_pages_have_no_private_mobile_navigation(runtime):
    client = app.test_client()
    document = DashboardHTML(client.get('/login').get_data(as_text=True))
    assert not document.with_class('mobile-header')
    assert not document.with_class('mobile-dock')


@pytest.mark.parametrize('path', ['/dashboard', '/add', '/happ/requests'])
def test_mobile_account_keeps_the_panel_install_guide_link(runtime, path):
    document = page('alice', path)
    menu, = document.with_class('mobile-account-panel')
    controls = document.within(menu)
    links = [node for node in controls if node['tag'] == 'a']
    guide, = [node for node in links if node['attrs']['href'] == '/pwa/install']
    prompt, = [node for node in controls if 'data-pwa-prompt' in node['attrs']]
    assert any('data-tour-start' in node['attrs'] for node in controls)
    assert guide['text'].strip() == prompt['text'].strip() == t('pwa_install_action', 'ru')
    assert '/help/install' not in {node['attrs']['href'] for node in links}
