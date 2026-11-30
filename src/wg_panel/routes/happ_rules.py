"""Site-managed Happ routing domains with independent asynchronous publication."""

import re
from datetime import UTC, datetime

from flask import abort, flash, jsonify, redirect, request, session, url_for

from .. import core, family_dns_requests, happ_pilot, happ_shared_rules, smart_vpn_catalog
from ..auth import admin_required, approved_required
from ..i18n import t
from ..security import client_ip, public_rate_limiter
from ..ui import render_page
from .family_dns import _proposal_error


def _require_managed():
    if not happ_pilot.pilot_enabled() or not happ_shared_rules.managed_mode():
        abort(404)


def _time_label(value):
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).strftime("%d.%m.%Y %H:%M UTC")
    except (AttributeError, TypeError, ValueError, OverflowError):
        return "—"


def _publication(revision):
    try:
        state = happ_shared_rules.publication_status(core.DATA_DIR, revision)
        if state.get("status") in {"never", "pending", "updated", "unchanged", "error"}:
            return state
    except (OSError, ValueError):
        pass
    return {"status": "error", "last_attempt_at": None, "last_success_at": None,
            "commit": None, "published_revision": None}


def _catalog_context(rules, categories, *, member=False):
    limit = smart_vpn_catalog.SEARCH_LIMIT
    query = request.args.get('q', '')[:limit].strip()
    catalog = None
    if rules is not None:
        groups = smart_vpn_catalog.group_domains(rules, categories)
        catalog = smart_vpn_catalog.search_domains(groups, query)
    result = {
        'catalog': catalog,
        'match_count': sum(len(domains) for domains in (catalog or {}).values()),
        'domain_count': len(rules or ()),
        'search_query': query,
        'search_limit': limit,
    }
    if member:
        result['services'] = smart_vpn_catalog.group_services(catalog or {})
    return result


@core.app.route("/admin/happ-rules")
@approved_required
@admin_required
def admin_happ_rules():
    _require_managed()
    state = None
    try:
        state = happ_shared_rules.load_snapshot(core.DATA_DIR, happ_pilot.shared_rules_url())
    except (OSError, ValueError):
        pass
    records, categories, requests_error = [], {}, False
    try:
        records, categories = family_dns_requests.smart_admin_catalog()
    except family_dns_requests.RequestError:
        requests_error = True
    catalog = _catalog_context(state['rules'] if state else None, categories)
    if request.args.get('view') == 'results':
        if not state or requests_error:
            abort(503)
        return render_page('admin_catalog_results.html', 'happ_admin_title', auth_view=True,
                           state=state, **catalog)
    users = core.load_users()
    proposals = [item for item in records
                 if users.get(item['username'], {}).get('account_id') == item['account_id']]
    return render_page(
        "happ_rules.html", "happ_admin_title", state=state, publication=_publication(state['revision']) if state else None,
        time_label=_time_label, proposals=proposals, requests_error=requests_error,
        default_category=smart_vpn_catalog.default_category,
        **catalog,
    ), 200 if state else 503


def _enqueue_publication():
    return happ_shared_rules.enqueue_publication()


def _change(operation):
    try:
        if (set(request.form) - {"csrf_token", "domain", "revision"}
                or any(len(request.form.getlist(field)) != 1
                       for field in ("csrf_token", "domain", "revision"))):
            raise ValueError("invalid_domain")
        domain = request.form["domain"]
        if not domain or len(domain) > 253:
            raise ValueError("invalid_domain")
        revision = request.form["revision"]
        if not re.fullmatch(r"[0-9a-f]{64}", revision):
            raise ValueError("stale_revision")
        source = happ_pilot.shared_rules_url()
        previous = happ_shared_rules.load_snapshot(core.DATA_DIR, source)["revision"]
        changed = happ_shared_rules.change(core.DATA_DIR, source, operation, domain, revision)
    except (OSError, ValueError) as failure:
        code = str(failure)
        if code not in {"invalid_domain", "stale_revision", "unavailable"}:
            code = "unavailable"
        flash(t("happ_admin_error_" + code, core._lang()), "error")
        return redirect(url_for("admin_happ_rules"), code=303)
    if changed["revision"] == previous:
        flash(t("happ_admin_unchanged", core._lang()), "ok")
    else:
        flash(t("happ_admin_added" if operation == "add" else "happ_admin_removed",
                core._lang()), "ok")
        if not _enqueue_publication():
            flash(t("happ_admin_queue_delayed", core._lang()), "error")
    return redirect(url_for("admin_happ_rules"), code=303)


@core.app.route("/admin/happ-rules/add", methods=["POST"])
@approved_required
@admin_required
def admin_happ_rules_add():
    _require_managed()
    return _change("add")


@core.app.route("/admin/happ-rules/remove", methods=["POST"])
@approved_required
@admin_required
def admin_happ_rules_remove():
    _require_managed()
    return _change("remove")


@core.app.route('/happ/requests', methods=['GET', 'POST'])
@approved_required
def smart_vpn_requests_page():
    _require_managed()
    username = session['user']
    user = core.load_users()[username]
    if request.method == 'POST':
        return _submit_smart_proposal(username, user['account_id'])
    return _render_smart_catalog(user['account_id'], can_propose=not user.get('paused'))


def _proposal_values():
    return {field: request.form.get(field, '') for field in ('domain', 'category', 'reason')}


def _submit_smart_proposal(username, account_id):
    wants_json = request.accept_mimetypes.best_match(['text/html', 'application/json']) == 'application/json'

    def failure(field, message, status, headers=None):
        errors = {field: message}
        body = (jsonify(ok=False, errors=errors) if wants_json
                else _render_smart_catalog(account_id, values=_proposal_values(), errors=errors))
        return body, status, headers or {}

    allowed, retry = public_rate_limiter.consume(
        'smart_vpn_proposal', account_id + ':' + client_ip(), 5, 3600)
    if not allowed:
        return failure(
            'form', t('smart_proposal_rate_limited', core._lang()), 429, {'Retry-After': str(retry)},
        )

    try:
        domains, reasons = request.form.getlist('domain'), request.form.getlist('reason')
        categories = request.form.getlist('category')
        if len(domains) != 1:
            raise family_dns_requests.RequestError('invalid_domain')
        if len(reasons) > 1:
            raise family_dns_requests.RequestError('invalid_reason')
        if len(categories) > 1 or (not categories and (wants_json or 'proposal_form' in request.form)):
            raise family_dns_requests.RequestError('invalid_category')
        record, created = family_dns_requests.submit(
            username, account_id, domains[0], reasons[0] if reasons else '',
            kind='smart', category=categories[0] if categories else None,
        )
    except family_dns_requests.RequestError as error:
        field = {'invalid_domain': 'domain', 'invalid_reason': 'reason',
                 'invalid_category': 'category'}.get(error.code, 'form')
        status = {'capacity': 409, 'ineligible': 403}.get(error.code, 503 if field == 'form' else 422)
        return failure(field, _proposal_error(error), status)

    if created:
        from ..family_dns_notifications import notify_request
        notify_request(record, kind='smart')
    message = t('family_request_submitted' if created else 'family_request_duplicate', core._lang())
    if wants_json:
        try:
            proposals = family_dns_requests.list_requests(account_id, kind='smart')
        except family_dns_requests.RequestError:
            history = None
        else:
            history = render_page('smart_request_history.html', 'smart_request_title',
                                  proposals=proposals, default_category=smart_vpn_catalog.default_category)
        return jsonify(ok=True, message=message, history=history), 201 if created else 200
    flash(message, 'ok')
    return redirect(url_for('smart_vpn_requests_page'), code=303)


def _render_smart_catalog(account_id, *, values=None, errors=None, can_propose=True):
    rules = None
    try:
        rules = happ_shared_rules.load_snapshot(core.DATA_DIR, happ_pilot.shared_rules_url())['rules']
    except (OSError, ValueError):
        pass
    proposals, categories, unavailable = [], {}, False
    try:
        proposals, categories = family_dns_requests.smart_member_catalog(account_id)
    except family_dns_requests.RequestError:
        unavailable = True
    catalog = _catalog_context(rules, categories, member=True)
    catalog['offer_proposal'] = can_propose and not unavailable
    if request.method == 'GET' and request.args.get('view') == 'results':
        if unavailable or rules is None:
            abort(503)
        return render_page('member_catalog_results.html', 'smart_request_title', auth_view=True, **catalog)
    return render_page(
        'smart_vpn_catalog.html', 'smart_request_title',
        category_choices=smart_vpn_catalog.CATEGORIES,
        default_category=smart_vpn_catalog.default_category,
        proposals=proposals, unavailable=unavailable,
        proposal_values=values or {}, proposal_errors=errors or {},
        proposal_open=bool(errors) or request.args.get('propose') == '1',
        **catalog,
    )


@core.app.route('/admin/happ-rules/requests/<request_id>/<decision>', methods=['POST'])
@approved_required
@admin_required
def admin_smart_vpn_review(request_id, decision):
    _require_managed()
    if decision not in {'approve', 'reject'}:
        abort(404)
    try:
        family_dns_requests.review(request_id, decision, session['user'], kind='smart')
        flash(t('smart_request_approved' if decision == 'approve'
                else 'family_request_reviewed_reject', core._lang()), 'ok')
    except family_dns_requests.RequestError as failure:
        flash(_proposal_error(failure), 'error')
    return redirect(url_for('admin_happ_rules'), code=303)
