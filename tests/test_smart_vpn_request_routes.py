"""Smart routing requests use independent approvals and never unblock family DNS."""
# Shared runtime fixture intentionally shadows test arguments.
# ruff: noqa: F811
import copy
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from test_dashboard import DashboardHTML
from test_happ_rules_routes import CSRF, browser, runtime  # noqa: F401
from werkzeug.datastructures import MultiDict

from wg_panel import app, core, family_dns, family_dns_requests, happ_shared_rules, security
from wg_panel import family_dns_notifications as notices
from wg_panel import smart_vpn_catalog
from wg_panel.i18n import t
from wg_panel.routes import happ_rules as pages
from wg_panel.routes import telegram as callbacks

AJAX = {'Accept': 'application/json'}


@pytest.fixture
def proposals(runtime, monkeypatch):
    queued = []
    monkeypatch.setattr(notices, 'submit_background', lambda *args: queued.append(args) or True)
    monkeypatch.setattr(pages, 'public_rate_limiter', security.WindowRateLimiter())
    monkeypatch.setattr(family_dns, 'status', lambda: pytest.fail('Smart approval touched DNS'))
    monkeypatch.setattr(family_dns, 'change', lambda *args: pytest.fail('Smart approval changed DNS'))
    return queued


def form(**extra):
    return {'csrf_token': CSRF, 'domain': 'new.example.org', 'reason': 'Route this service', **extra}


def submit(**extra):
    assert browser('member').post('/happ/requests', data=form(**extra)).status_code == 303
    return family_dns_requests.list_requests(kind='smart')[0]


@pytest.mark.parametrize("language, approval, empty_state", [
    ("ru", "домен и его поддомены", "Вы ещё не предлагали сайты"),
    ("en", "the domain and its subdomains", "You haven’t suggested any sites yet"),
])
def test_member_sees_shared_approval_scope_and_empty_history(runtime, language, approval, empty_state):
    body = browser("member").get("/happ/requests", headers={"Accept-Language": language}).get_data(as_text=True)
    assert approval in body and empty_state in body
    assert "smart_member_" not in body
    comment = body.split('<details class="smart-request-comment">', 1)[1].split("</details>", 1)[0]
    assert 'name="reason"' in comment


def test_unavailable_history_does_not_claim_no_requests(runtime, monkeypatch):
    def unavailable(*args, **kwargs):
        raise family_dns_requests.RequestError("unavailable")

    monkeypatch.setattr(family_dns_requests, "smart_member_catalog", unavailable)
    body = browser("member").get("/happ/requests").get_data(as_text=True)
    assert 'role="alert"' in body
    assert 'id="request-domain"' not in body and "Your requests</h2>" not in body
    assert "example.org</li>" in body


def test_unavailable_shared_list_still_displays_the_request_form(runtime, monkeypatch):
    def unavailable(*args):
        raise OSError("Synthetic unreadable list")

    monkeypatch.setattr(happ_shared_rules, "load_snapshot", unavailable)
    body = browser("member").get("/happ/requests").get_data(as_text=True)
    assert "The shared site list is temporarily unavailable." in body
    assert 'id="request-domain"' in body and "Your requests</h2>" in body


def test_ordinary_nonfamily_user_can_submit_without_mutating_lists(proposals, runtime):
    client = browser('member')
    client.post('/happ/requests', data=form())
    client.post('/happ/requests', data=form(domain='NEW.EXAMPLE.ORG.'))
    assert runtime.calls == [] and runtime.queued == []
    assert len(family_dns_requests.list_requests(kind='smart')) == 1
    assert family_dns_requests.list_requests() == []
    assert len(proposals) == 1
    _, text, silent, parse_mode, buttons = proposals[0]
    assert 'Умный VPN' in text and 'Семейный DNS не изменится' in text
    assert silent and parse_mode is None
    assert all(button['callback_data'].startswith('smart:') for button in buttons[0])
    body = client.get('/happ/requests', headers={'Accept-Language': 'ru'}).get_data(as_text=True)
    assert '<h1>Сайты через VPN</h1>' in body and 'Ожидает одобрения' in body
    assert 'smart_request_' not in body
    history = body.split('<ul class="smart-request-history">', 1)[1].split("</ul>", 1)[0]
    assert "new.example.org" in history and "Ожидает одобрения" in history
    assert "Route this service" in history and "<table" not in history


def test_member_catalog_groups_existing_rules_and_offers_manual_categories(runtime):
    runtime.snapshot['rules'] = [
        'domain:api.openai.com', 'domain:copilot.github.com', 'domain:github.com',
        'domain:bbc.co.uk', 'domain:fakeopenai.com', 'domain:notgithub.com',
    ]
    body = browser('member').get('/happ/requests').get_data(as_text=True)
    assert '<h1>Sites via VPN</h1>' in body
    assert 'name="category" required' in body and 'value="" selected disabled' in body
    page = DashboardHTML(body)
    rows = {}
    for group in page.with_class('smart-catalog-group'):
        children = page.within(group)
        name, = [node['text'] for node in children if node['tag'] == 'strong']
        categories = [node['text'] for node in children
                      if 'smart-catalog-group-category' in node['attrs'].get('class', '').split()]
        domains = [node['text'] for node in children if node['tag'] == 'li']
        rows[name] = (categories, domains)
    assert rows == {
        'ChatGPT': (['AI tools'], ['api.openai.com']),
        'GitHub Copilot': (['AI tools'], ['copilot.github.com']),
        'BBC': (['News and media'], ['bbc.co.uk']),
        'GitHub': (['Software and developer tools'], ['github.com']),
        'Other sites': ([], ['fakeopenai.com', 'notgithub.com']),
    }


@pytest.mark.parametrize("view", [None, "results"])
def test_catalog_loads_distinct_local_service_and_category_artwork(runtime, monkeypatch, view):
    services = smart_vpn_catalog._SERVICES
    expected = {service.title: f"/static/route-{service.mark}.svg" for service in services}
    categories = {
        f"fixture-{category}.example.org": category
        for category in smart_vpn_catalog.CATEGORIES
    }
    expected.update({
        t(f"smart_category_{category}", "en"): f"/static/catalog-category-{category}.svg"
        for category in categories.values()
    })
    assert len(set(expected.values())) == len(services) + len(categories)
    runtime.snapshot["rules"] = [
        *(f"domain:fixture.{service.domains[0]}" for service in services),
        *(f"domain:{domain}" for domain in categories),
        "domain:another.example.org",
    ]
    monkeypatch.setattr(family_dns_requests, "smart_member_catalog", lambda _account: ([], categories))
    client = browser("member")
    response = client.get(
        "/happ/requests", query_string={"view": view, "q": "fixture"} if view else {},
    )
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert ("another.example.org" in html) == (view is None)
    page = DashboardHTML(html)
    actual = {}
    for row in page.with_class("smart-catalog-group"):
        nodes = page.within(row)
        name, = [node["text"] for node in nodes if node["tag"] == "strong"]
        mark, = [node for node in nodes if node["attrs"].get("class") == "smart-catalog-mark"]
        assert mark["attrs"]["aria-hidden"] == "true"
        image, = page.within(mark)
        assert image["tag"] == "img" and image["attrs"]["alt"] == ""
        assert image["attrs"]["width"] == image["attrs"]["height"] == "24"
        actual[name] = image["attrs"]["src"]
    assert actual == expected

    for src in actual.values():
        logo = client.get(src)
        assert logo.status_code == 200 and logo.mimetype == "image/svg+xml"
        svg = ET.fromstring(logo.data)
        assert svg.tag == "{http://www.w3.org/2000/svg}svg"
        assert svg.find(".//{http://www.w3.org/2000/svg}path") is not None


@pytest.mark.parametrize('query,expected', [
    ('Spotify', ['scdn.co', 'spotify.com']),
    ('Спотифай', ['scdn.co', 'spotify.com']),
    ('Музыка', ['scdn.co', 'spotify.com']),
    ('https://open.spotify.com./playlist', ['spotify.com']),
    ('scdn.co', ['scdn.co']),
    ('fakespotify.com', []),
    ('spotify.com.example.org', []),
    ('ify.com', []),
])
def test_member_spotify_search_groups_only_matching_active_domains(runtime, query, expected):
    runtime.snapshot['rules'] = ['domain:scdn.co', 'domain:spotify.com', 'domain:notspotify.com']
    response = browser('member').get('/happ/requests', query_string={'q': query, 'view': 'results'})
    assert response.status_code == 200
    document = DashboardHTML(response.get_data(as_text=True))
    proposals = [node for node in document.nodes if 'data-smart-empty-proposal' in node['attrs']]
    if expected:
        group, = document.with_class('smart-catalog-group')
        assert [node['text'] for node in document.within(group) if node['tag'] == 'li'] == expected
        assert 'Spotify' in group['text'] and 'Music' in group['text']
        assert any(node['attrs'].get('src') == '/static/route-spotify.svg'
                   for node in document.within(group))
        assert not proposals
    else:
        assert not document.with_class('smart-catalog-group')
        proposal, = proposals
        assert proposal['attrs']['href'] == '/happ/requests?propose=1#smart-site-proposal'


def test_paused_member_empty_search_does_not_offer_a_proposal(runtime):
    core.mutate_users(lambda users: users['member'].update(paused=True))
    response = browser('member').get('/happ/requests?q=different.example.test&view=results')
    assert response.status_code == 200
    document = DashboardHTML(response.get_data(as_text=True))
    assert not document.with_class('smart-catalog-group')
    assert not any('data-smart-empty-proposal' in node['attrs'] for node in document.nodes)


@pytest.mark.parametrize('admin', [False, True])
@pytest.mark.parametrize('query, expected', [
    ('  CHATgpt  ', ['api.openai.com', 'oaistatic.com']),
    ('https://new.api.OPENAI.COM./article?section=1', ['api.openai.com']),
    ('Новости', ['bbc.co.uk']),
    ('https://пример.рф./page', ['xn--e1afmkfd.xn--p1ai']),
    ('prefix-xn--', ['prefix-xn--word.com']),
    ('https://[broken.example.com', []),
    ('no-such-service', []),
])
def test_shared_catalog_search_matches_names_domains_and_categories(runtime, admin, query, expected):
    runtime.snapshot['rules'] = [
        'domain:api.openai.com', 'domain:oaistatic.com', 'domain:bbc.co.uk',
        'domain:xn--e1afmkfd.xn--p1ai', 'domain:prefix-xn--word.com', 'domain:xn--.com',
    ]
    path = '/admin/happ-rules' if admin else '/happ/requests'
    scope_id = 'shared-domain-table' if admin else 'shared-site-list'
    response = browser('operator' if admin else 'member').get(path, query_string={'q': query})
    assert response.status_code == 200
    page = DashboardHTML(response.get_data(as_text=True))
    ids = [node['attrs']['id'] for node in page.nodes if 'id' in node['attrs']]
    assert len(ids) == len(set(ids))
    scope, = [node for node in page.nodes if node['attrs'].get('id') == scope_id]
    nodes = page.within(scope)
    form_node, = [node for node in nodes if node['attrs'].get('role') == 'search']
    assert form_node['attrs']['method'] == 'get'
    assert form_node['attrs']['action'] == f'{path}#{scope_id}'
    field, = [node for node in page.within(form_node) if node['attrs'].get('name') == 'q']
    assert field['attrs']['value'] == query.strip() and field['attrs']['type'] == 'search'
    assert not any(node['tag'] in {'a', 'button'} for node in page.within(form_node))
    assert field['attrs']['aria-controls'] == 'catalog-results'
    assert [node['text'] for node in nodes if node['tag'] == ('strong' if admin else 'li')] == expected
    if admin and expected:
        assert any(node['tag'] == 'th' and node['text'] == 'Category' for node in nodes)
        remove_forms = [node for node in nodes if node['attrs'].get('action') == '/admin/happ-rules/remove']
        assert len(remove_forms) == len(expected)
    elif not admin:
        assert all('open' in node['attrs'] for node in nodes if node['tag'] == 'details')
    if not expected:
        notice, = [node for node in nodes if node['attrs'].get('role') == 'status']
        assert 'Try a different service, domain or category.' in notice['text']


@pytest.mark.parametrize('count,query,expanded', [(2, '', False), (10, 'demo', True), (11, 'demo', False)])
def test_auto_expansion_counts_matching_domains_across_categories(runtime, count, query, expanded):
    rules = [f'domain:demo-{n}.openai.com' for n in range(count - 1)]
    runtime.snapshot['rules'] = rules + ['domain:demo.github.com', 'domain:bbc.com']
    client = browser('member')
    for view in ('', 'results'):
        response = client.get('/happ/requests', query_string={'q': query, 'view': view})
        assert response.status_code == 200
        page = DashboardHTML(response.get_data(as_text=True))
        groups = page.with_class('smart-catalog-group')
        assert len(groups) == (2 if query else 3)
        assert all(('open' in group['attrs']) == expanded for group in groups)
        assert bool(page.with_class('smart-catalog-search')) == (not view)


def test_admin_search_fragment_preserves_removal_confirmation(runtime):
    runtime.snapshot['rules'] = ['domain:anthropic.com', 'domain:bbc.com']
    client = browser('operator')
    response = client.get('/admin/happ-rules?view=results&q=claude')
    assert response.status_code == 200
    page = DashboardHTML(response.get_data(as_text=True))
    remove, = [node for node in page.nodes if node['tag'] == 'form']
    assert 'anthropic.com' in remove['attrs']['data-confirm']
    assert remove['attrs']['action'] == '/admin/happ-rules/remove'
    assert 'bbc.com' not in response.get_data(as_text=True)


def test_modal_has_a_noscript_open_path_and_history_is_below_the_catalog(runtime):
    client = browser('member')
    page = DashboardHTML(client.get('/happ/requests').get_data(as_text=True))
    nodes = {node['attrs']['id']: node for node in page.nodes if 'id' in node['attrs']}
    trigger, = [node for node in page.nodes if 'data-smart-proposal-trigger' in node['attrs']]
    fallback, = [node for node in page.nodes if 'data-smart-proposal-link' in node['attrs']]
    assert trigger['tag'] == 'button' and trigger['attrs']['type'] == 'button'
    dialog = nodes[trigger['attrs']['aria-controls']]
    assert dialog['tag'] == 'dialog' and dialog['attrs']['aria-labelledby'] in nodes
    assert 'hidden' in nodes['smart-site-proposal']['attrs']
    catalog, = page.with_class('smart-catalog')
    history = nodes['smart-request-history']
    assert catalog['ancestors'] == history['ancestors']
    assert page.nodes.index(catalog) < page.nodes.index(history)

    fallback_page = DashboardHTML(client.get(fallback['attrs']['href']).get_data(as_text=True))
    panel, = fallback_page.with_class('smart-proposal-panel')
    assert 'hidden' not in panel['attrs']
    form_node, = [node for node in fallback_page.within(panel) if node['tag'] == 'form']
    assert form_node['attrs']['method'] == 'post'
    assert form_node['attrs']['action'].endswith('#smart-site-proposal')


@pytest.mark.parametrize('field, values, error', [
    ('domain', {'domain': 'https://new.example.org/page'}, 'Enter a domain without a URL or IP address.'),
    ('reason', {'reason': 'x' * 501}, 'Use a comment of at most 500 characters.'),
    ('category', {'category': ''}, 'Choose a site category.'),
])
def test_invalid_form_preserves_values_and_focuses_error_without_redirect(proposals, field, values, error):
    data = form(proposal_form='1', category='news', reason='<em>private text</em>')
    data.update(values)
    client = browser('member')
    response = client.post('/happ/requests', data=data)
    assert response.status_code == 422 and 'Location' not in response.headers
    page = DashboardHTML(response.get_data(as_text=True))
    nodes = {node['attrs']['id']: node for node in page.nodes if 'id' in node['attrs']}
    assert 'hidden' not in nodes['smart-site-proposal']['attrs']
    invalid = nodes[f'request-{field}']
    assert invalid['attrs']['aria-invalid'] == 'true' and 'autofocus' in invalid['attrs']
    assert f'request-{field}-error' in invalid['attrs']['aria-describedby'].split()
    assert nodes[f'request-{field}-error']['text'] == error
    assert nodes['request-domain']['attrs']['value'] == data['domain']
    assert nodes['request-reason']['text'] == data['reason']
    selected, = [node for node in page.within(nodes['request-category']) if 'selected' in node['attrs']]
    assert selected['attrs']['value'] == data['category']
    assert client.post('/happ/requests', data=data, headers=AJAX).get_json() == {
        'ok': False, 'errors': {field: error},
    }
    assert proposals == []


@pytest.mark.parametrize('enhanced', [False, True])
def test_throttled_submission_reports_retry_and_keeps_form_available(proposals, monkeypatch, enhanced):
    monkeypatch.setattr(pages.public_rate_limiter, 'consume', lambda *_args: (False, 37))
    response = browser('member').post(
        '/happ/requests', data=form(category='news'), headers=AJAX if enhanced else {},
    )
    assert response.status_code == 429 and response.headers['Retry-After'] == '37'
    message = 'Too many attempts. Wait and try sending your request again.'
    if enhanced:
        assert response.get_json() == {'ok': False, 'errors': {'form': message}}
    else:
        page = DashboardHTML(response.get_data(as_text=True))
        nodes = {node['attrs']['id']: node for node in page.nodes if 'id' in node['attrs']}
        assert 'hidden' not in nodes['smart-site-proposal']['attrs']
        assert nodes['smart-proposal-form-error']['text'] == message
        assert nodes['request-domain']['attrs']['value'] == 'new.example.org'
        assert nodes['request-reason']['text'] == 'Route this service'
    assert proposals == []


def test_modal_submission_updates_own_history_and_duplicate_stays_idempotent(proposals):
    observer_account = core.load_users()['operator']['account_id']
    family_dns_requests.submit('operator', observer_account, 'other.example.org',
                               'Private administrator draft', kind='smart', category='software')
    client = browser('member')
    data = form(category='ai', reason='<script>Private draft</script>')
    invalid_csrf = client.post('/happ/requests', data={**data, 'csrf_token': 'invalid'}, headers=AJAX)
    assert invalid_csrf.status_code == 400
    for expected_status in (201, 200):
        response = client.post('/happ/requests', data=data, headers=AJAX)
        assert response.status_code == expected_status and 'Location' not in response.headers
        result = response.get_json()
        assert result['ok'] and result['message']
        history = result['history']
        assert 'new.example.org' in history and 'AI tools' in history
        assert '&lt;script&gt;Private draft&lt;/script&gt;' in history
        assert 'other.example.org' not in history and 'Private administrator draft' not in history
    assert len(proposals) == 1


def test_category_is_validated_with_no_invalid_requests_or_notifications(proposals):
    client = browser('member')
    invalid = [form(category=''), form(category='new-custom-category'),
               MultiDict([*form(category='news').items(), ('category', 'payments')])]
    for data in invalid:
        response = client.post('/happ/requests', data=data, follow_redirects=True)
        assert 'Choose a site category.' in response.get_data(as_text=True)
    assert family_dns_requests.list_requests(kind='smart') == [] and proposals == []


def test_selected_category_persists_through_review_and_history_pruning(proposals, runtime):
    core.mutate_users(lambda users: users.update(observer={
        'role': 'user', 'approved': True, 'session_version': 1,
    }))
    member, observer, admin = browser('member'), browser('observer'), browser()
    assert member.post('/happ/requests', data=form(category='payments')).status_code == 303
    record, = family_dns_requests.list_requests(kind='smart')
    assert record['category'] == 'payments'
    assert 'Категория: Платежи и подписки' in proposals[0][1]
    assert '<td data-label="Category">Payments and subscriptions</td>' in admin.get(
        '/admin/happ-rules').get_data(as_text=True)
    assert record['domain'] not in observer.get('/happ/requests').get_data(as_text=True)

    assert admin.post(f"/admin/happ-rules/requests/{record['id']}/approve", data=form()).status_code == 303
    approved, = family_dns_requests.list_requests(kind='smart')
    assert approved['status'] == 'approved' and approved['category'] == 'payments'
    history = member.get('/happ/requests').get_data(as_text=True).split('smart-request-history">')[1]
    assert 'Payments and subscriptions' in history and 'Route this service' in history

    body = observer.get('/happ/requests').get_data(as_text=True)
    for private in (record['id'], record['account_id'], 'Route this service'):
        assert private not in body

    # The public category outlives the bounded private review history.
    path = Path(core.DATA_DIR) / 'smart_vpn_requests.json'
    store = json.loads(path.read_text(encoding='utf-8'))
    store['requests'] = []
    core.write_json_private(str(path), store)
    body = observer.get('/happ/requests').get_data(as_text=True)
    group = body.split('<details class="smart-catalog-group">')[1].split('</details>', 1)[0]
    assert 'Payments and subscriptions' in group and '<li>new.example.org</li>' in group
    admin_body = admin.get('/admin/happ-rules', query_string={'q': 'Payments'}).get_data(as_text=True)
    assert '<strong>new.example.org</strong>' in admin_body
    assert '<td data-label="Category">Payments and subscriptions</td>' in admin_body
    assert '<strong>example.org</strong>' not in admin_body

    runtime.snapshot['rules'].remove('domain:new.example.org')
    assert record['domain'] not in observer.get('/happ/requests').get_data(as_text=True)


def test_archive_write_failure_recovers_before_pruning_approved_history(proposals, monkeypatch):
    record = submit(category='payments')
    original_write = core.write_json_private

    def temporarily_unavailable(path, data):
        if Path(path).name == 'smart_vpn_categories.json':
            raise OSError('Synthetic temporary sidecar permission error')
        return original_write(path, data)

    monkeypatch.setattr(core, 'write_json_private', temporarily_unavailable)
    assert family_dns_requests.review(record['id'], 'approve', 'operator', kind='smart')[
        'status'] == 'approved'
    monkeypatch.setattr(family_dns_requests, 'MAX_RECORDS', 1)
    new_request = ('member', record['account_id'], 'another.example.org')
    with pytest.raises(family_dns_requests.RequestError, match='unavailable'):
        family_dns_requests.submit(*new_request, kind='smart', category='news')
    assert family_dns_requests.list_requests(kind='smart')[0]['id'] == record['id']

    monkeypatch.setattr(core, 'write_json_private', original_write)
    other, created = family_dns_requests.submit(*new_request, kind='smart', category='news')
    assert created and family_dns_requests.list_requests(kind='smart') == [other]
    _, categories = family_dns_requests.smart_member_catalog(record['account_id'])
    assert categories == {'new.example.org': 'payments'}


def test_smart_web_approval_uses_managed_revision_and_publication_once(proposals, runtime):
    record = submit()
    url = f"/admin/happ-rules/requests/{record['id']}/approve"
    assert browser('member').post(url, data=form()).status_code == 302
    assert runtime.calls == []
    admin = browser()
    assert admin.post(url, data=form()).status_code == 303
    assert admin.post(url, data=form()).status_code == 303
    assert family_dns_requests.list_requests(kind='smart')[0]['status'] == 'approved'
    assert 'domain:new.example.org' in runtime.snapshot['rules']
    assert len([row for row in runtime.calls if row[0] == 'change']) == 1
    assert len(runtime.queued) == 1


def test_pending_rejection_never_applies_or_publishes(proposals, runtime):
    record = submit()
    response = browser().post(f"/admin/happ-rules/requests/{record['id']}/reject", data=form())
    assert response.status_code == 303
    assert runtime.calls == [] and runtime.queued == []
    assert family_dns_requests.list_requests(kind='smart')[0]['status'] == 'rejected'


def test_csrf_authentication_and_account_lifecycle_protect_submit_and_review(proposals):
    assert browser(None).post('/happ/requests', data=form()).status_code == 302
    assert browser('member').post('/happ/requests', data=form(csrf_token='wrong')).status_code == 400
    record = submit()
    url = f"/admin/happ-rules/requests/{record['id']}/approve"
    assert browser().get(url).status_code == 405
    assert browser().post(url, data=form(csrf_token='wrong')).status_code == 400
    core.mutate_users(lambda users: users['member'].update(account_id='f' * 64))
    body = browser('member').get('/happ/requests').get_data(as_text=True)
    assert 'new.example.org' not in body
    browser().post(url, data=form())
    assert family_dns_requests.list_requests(kind='smart')[0]['status'] == 'pending'


def test_publication_backpressure_does_not_revert_active_routing(proposals, runtime, monkeypatch):
    record = submit()
    from wg_panel import happ_shared_rules
    monkeypatch.setattr(happ_shared_rules, 'enqueue_publication', lambda: False)
    browser().post(f"/admin/happ-rules/requests/{record['id']}/approve", data=form())
    assert 'domain:new.example.org' in runtime.snapshot['rules']
    assert family_dns_requests.list_requests(kind='smart')[0]['status'] == 'approved'


def test_telegram_smart_callback_and_legacy_request_payload(proposals, monkeypatch):
    record = submit(category='news')
    request_path = Path(core.DATA_DIR) / 'smart_vpn_requests.json'
    category_path = Path(core.DATA_DIR) / 'smart_vpn_categories.json'

    def legacy_record():
        store = json.loads(request_path.read_text(encoding='utf-8'))
        assert set(store) == {'version', 'requests'} and store['version'] == 1
        item, = store['requests']
        assert set(item) == {
            'id', 'username', 'account_id', 'domain', 'reason', 'status', 'created_at',
            'reviewed_at', 'reviewer', 'claim', 'lease_until',
        }
        return item

    assert legacy_record()['status'] == 'pending'
    # The previous application writes approval status through the same legacy request store.
    monkeypatch.setattr(family_dns_requests, '_review_result', lambda _path, item, _kind: dict(item))
    jobs, replies, edits = [], [], []
    monkeypatch.setattr(callbacks, 'TG_CHAT_ID', '42')
    monkeypatch.setattr(callbacks, 'TG_WEBHOOK_SECRET', 'synthetic-secret')
    monkeypatch.setattr(callbacks, 'answer_callback', lambda *args: replies.append(args))
    monkeypatch.setattr(callbacks, 'edit_tg_message', lambda *args, **kw: edits.append((args, kw)))
    monkeypatch.setattr(callbacks, 'submit_background', lambda *args: jobs.append(args) or True)
    payload = {'callback_query': {'id': 'cb', 'from': {'id': 42},
               'message': {'chat': {'id': 42}, 'message_id': 10},
               'data': f"smart:approve:{record['id']}"}}
    headers = {'X-Telegram-Bot-Api-Secret-Token': 'synthetic-secret'}
    client = app.test_client()
    assert client.post('/tg_webhook', json=payload).status_code == 403
    bad = copy.deepcopy(payload)
    bad['callback_query']['from']['id'] = 41
    assert client.post('/tg_webhook', json=bad, headers=headers).status_code == 403
    assert jobs == []
    assert client.post('/tg_webhook', json=payload, headers=headers).status_code == 200
    jobs[0][0](*jobs[0][1:])
    assert legacy_record()['status'] == 'approved'
    assert json.loads(category_path.read_text(encoding='utf-8'))['sites'] == {}
    assert family_dns_requests.list_requests(kind='smart')[0]['category'] == 'news'
    body = browser('member').get('/happ/requests').get_data(as_text=True)
    group = body.split('<details class="smart-catalog-group">')[1].split('</details>', 1)[0]
    assert 'News and media' in group and '<li>new.example.org</li>' in group
    assert json.loads(category_path.read_text(encoding='utf-8'))['sites']['new.example.org'][-1] == 'news'
    assert 'Умного VPN' in edits[-1][0][2]
    assert edits[-1][1] == {'remove_buttons': True}
    assert family_dns_requests.list_requests() == []
