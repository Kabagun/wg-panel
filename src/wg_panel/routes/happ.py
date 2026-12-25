"""Owner-scoped Happ configuration and revocable read-only subscriptions."""
import base64
import hmac
import json
import re
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from flask import Response, abort, flash, redirect, request, session, url_for

from werkzeug.exceptions import NotFound
from ..device_plans import DEFAULT_DEVICE_LIMIT
from ..device_labels import MAX_DEVICE_LABEL_LENGTH, device_label, valid_new_device_name, validate_device_label
from .. import core, happ_pilot, wireguard
from ..account_policy import family_protection_enabled
from ..auth import admin_required, approved_required
from ..happ_config import MODES
from ..i18n import t
from ..security import client_ip, public_rate_limiter, rate_limited_response
from ..ui import render_page


def _require_pilot():
    if not happ_pilot.pilot_enabled():
        abort(404)


def _pilot_device(wg_name, *, public=False):
    _require_pilot()
    device = wireguard.get_device(wg_name)
    if (not happ_pilot.is_pilot_device(device) or device.get('deletion_protected')
            or device.get('vpn_type', 'wireguard') != 'wireguard'):
        abort(404)
    user = core.load_users().get(device['owner'], {})
    if not happ_pilot.available_for_user(user):
        abort(404)
    actor = core.load_users().get(session.get('user'), {})
    if (not public and device['owner'] != session.get('user')
            and actor.get('role') != 'admin'):
        abort(404)
    return device, user


def _mode(device):
    mode = request.values.get('mode', 'all' if device['safe_internet'] else 'custom')
    if mode not in MODES:
        abort(404)
    return mode


def _transport(device):
    from ..happ_runtime import selected_transport
    values = request.args.getlist('transport')
    if len(values) > 1:
        abort(404)
    selected = selected_transport(device)
    if values and values[0] != selected:
        abort(404)
    return selected


def _subscription_url(device, user, mode):
    base = core.app.config.get('HAPP_PUBLIC_BASE_URL', f'https://{core.DOMAIN}')
    return base.rstrip('/') + url_for('happ_subscription', wg_name=device['wg_name'],
                                      token=happ_pilot.subscription_token(device, user), mode=mode)


def _valid_export_mode(device, mode):
    return mode == 'bundle' or mode in MODES


@core.app.route('/admin/happ-pilot', methods=['GET', 'POST'], endpoint='happ_pilot')
@approved_required
@admin_required
def happ_pilot_page():
    _require_pilot()
    if request.method == 'POST':
        name = request.form.get('device', '').strip().lower()
        if not valid_new_device_name(name):
            flash(t('ui_name_hint', core._lang()), 'error')
        else:
            ok, wg_name, error = happ_pilot.create_pilot_device(session['user'], name)
            if ok:
                return redirect(url_for('view_happ_device', wg_name=wg_name), code=303)
            if error == 'Device limit reached':
                limit = core.load_users()[session['user']].get('max_devices', DEFAULT_DEVICE_LIMIT)
                flash(t('flash_add_limit', core._lang()).format(n=limit), 'error')
            else:
                flash(t('device_name_taken' if error == 'already_exists' else 'happ_create_failed', core._lang()), 'error')
        return redirect(url_for('happ_pilot'), code=303)
    user = core.load_users()[session['user']]
    own = wireguard.get_user_devices(session['user'])
    devices = []
    for name in own:
        device = wireguard.get_device(wireguard.client_name(session['user'], name))
        if happ_pilot.is_pilot_device(device):
            devices.append(device)
    limit = user.get('max_devices', DEFAULT_DEVICE_LIMIT)
    return render_page('happ_pilot.html', 'happ_title', devices=devices, max_devices=limit,
                       device_name_limit=MAX_DEVICE_LABEL_LENGTH,
                       can_add=not user.get('paused') and (limit == -1 or len(own) < limit))


@core.app.route('/device/<wg_name>/happ')
@approved_required
def view_happ_device(wg_name):
    try:
        device, user = _pilot_device(wg_name)
    except NotFound:
        return render_page('device_unavailable.html', 'device_unavailable_title'), 404
    mode = _mode(device)
    try:
        from ..happ_comparison import export_bundle
        transport = _transport(device)
        revision, rules = happ_pilot.get_rules(user['account_id'])
        config = happ_pilot.exported_config(device, mode, rules, transport)
        subscription_url = _subscription_url(device, user, 'bundle')
        shared_context = happ_pilot.shared_rules_context()
        comparison = export_bundle(device)
    except ValueError:
        return 'Happ configuration is unavailable.', 503
    import_url = 'happ://add/' + subscription_url
    from ..happ_runtime import transport_options
    from .devices import device_rename_context
    return render_page('happ_device.html', 'happ_title', device=device, wg_name=wg_name,
                       transport=transport, transport_options=transport_options(device),
                       mode=mode, modes=[{'id': key, 'title_key': 'happ_mode_' + key.replace('-', '_'),
                                         'enabled': True}
                                        for key in happ_pilot.BUNDLE_MODES], proxy_rules=rules,
                       rules_text='\n'.join(rule.removeprefix('domain:') for rule in rules)
                       if shared_context['shared_rules'] else '\n'.join(rules), rules_revision=revision,
                       config_json=json.dumps(config, ensure_ascii=False, indent=2),
                       subscription_url=subscription_url, import_url=import_url,
                       comparison_bundle=bool(comparison),
                       comparison_control=bool(comparison and len(comparison['configs']) == 5),
                       qr=happ_pilot.qr_for_link(import_url), owner_paused=False,
                       owner_pause_pending=False, **shared_context,
                       **device_rename_context(device, user))


def _response(device, mode, rules):
    from ..happ_comparison import export_bundle
    from ..happ_geosite_pilot import append_profile, apply_routing_header
    from ..happ_runtime import settings
    from ..happ_split_dns import (
        MOBILE_NETWORK_MARKER,
        apply_doh_trial,
        enabled_for,
        windows_system_dns_for,
    )
    from ..happ_subscription_info import subscription_title
    from ..happ_subscription_profiles import (
        append_windows_tun_trial,
        configure_fallback_network,
        configure_windows_tunnel,
        default_routing_header,
        standard_profiles,
        xray_dns_trial_first_profile,
    )
    client = re.match(r'^Happ/[^/\s]+/(Windows|macOS|iOS|Android)(?:/|$)', request.user_agent.string, re.I)
    platform = client[1].lower() if client else None
    transport = {'windows': 'wireguard', 'macos': 'wireguard',
                 'ios': 'vless-reality', 'android': 'vless-reality'}.get(platform)
    comparison = export_bundle(device) if mode == 'bundle' else None
    mobile = (platform in ('ios', 'android') and comparison is None
              and enabled_for(device, MOBILE_NETWORK_MARKER))
    config = (comparison['configs'] if comparison else
              happ_pilot.exported_bundle(device, rules) if mode == 'bundle' else
              happ_pilot.exported_config(device, mode, rules, _transport(device)))
    routing = (happ_pilot.comparison_routing_header(device, config)
               if comparison else happ_pilot.routing_header(device, mode, config))
    geosite_trial = None
    trial_first_profile = None
    standard = None
    if mode == 'bundle' and comparison is None:
        # Windows DNS policies need the individual Smart domains before GeoSite compaction.
        if platform != 'windows' or not windows_system_dns_for(device):
            config, geosite_trial = append_profile(device, config, rules)
        first_profile = xray_dns_trial_first_profile(device) if transport != 'wireguard' else None
        standard = standard_profiles(device, config, rules, dns_trial_first_profile=first_profile,
                                     transport=transport, mobile=mobile)
        if standard is not None:
            config = standard
            trial_first_profile = first_profile
            if not device['safe_internet'] and first_profile is None:
                routing = default_routing_header(routing)
        elif transport == 'vless-reality' and settings():
            config = happ_pilot.exported_bundle(device, rules, transport=transport)
            routing = happ_pilot.routing_header(device, mode, config)
        elif transport == 'wireguard' and any(out['tag'] == 'vpn' and out['protocol'] != 'wireguard'
                                             for profile in config for out in profile['outbounds']):
            config = happ_pilot.exported_bundle(device, rules, transport=transport)
            routing = happ_pilot.routing_header(device, mode, config)
    if comparison is None and standard is None and configure_fallback_network(device, mode, config, mobile=mobile):
        routing = default_routing_header(routing)
    if comparison is None and trial_first_profile is None:
        routing = apply_doh_trial(device, config, routing, mobile=mobile)
    tunnel_headers = {}
    if mode == 'bundle' and platform == 'windows' and comparison is None:
        tunnel_headers = configure_windows_tunnel(device, config)
        if not tunnel_headers:
            config = append_windows_tun_trial(device, config)
    response = Response(json.dumps(config, ensure_ascii=False, indent=2),
                        content_type='application/json; charset=utf-8')
    response.headers.set('Content-Disposition', 'attachment',
                         filename=f"{device['device']}-{mode}.json")
    response.headers['routing'] = apply_routing_header(routing, geosite_trial)
    response.headers['profile-title'] = 'base64:' + base64.b64encode(
        subscription_title(mode, comparison=bool(comparison), device_name=validate_device_label(device.get('display_label', ''))).encode('utf-8')).decode('ascii')
    response.headers['profile-update-interval'] = '1'
    response.headers['tun-enable'] = '1'
    response.headers['tun-type'] = 'xray' if platform == 'windows' else 'default'
    response.headers.update(tunnel_headers)
    response.vary.add('User-Agent')
    _presentation_headers(response, device, comparison, trial_first_profile=trial_first_profile)
    return response


@core.app.route('/happ/assets/geosite-pilot/<asset_id>/2/geosite.dat')
def happ_geosite_pilot_asset(asset_id):
    from ..happ_geosite_pilot import second_asset

    return _happ_geo_asset_response(second_asset(asset_id))


@core.app.route('/happ/assets/geoip-by-ru/<digest>/geoip.dat')
def happ_geosite_pilot_geoip_asset(digest):
    from ..happ_geosite_pilot import geoip_asset

    return _happ_geo_asset_response(geoip_asset(digest))


def _happ_geo_asset_response(data):
    if data is None:
        abort(404)
    return Response(data, content_type='application/octet-stream', headers={
        'Cache-Control': 'public, no-cache', 'X-Content-Type-Options': 'nosniff',
    })


def _presentation_headers(response, device, comparison, *, trial_first_profile=None):
    from ..happ_device_access import device_access_token
    from ..happ_subscription_info import build_headers
    from ..traffic import load_traffic

    # The public subscription reads cached counters only. Collection and Xray
    # API calls stay in the existing background collector, never this request.
    try:
        from ..happ_subscription_usage import read_monthly_usage
        now = datetime.now(UTC)
        history = load_traffic()
        names = list(dict.fromkeys(comparison['usage_sources'] if comparison else [device['wg_name']]))
        usages = [read_monthly_usage(history.get(name, {}), at=now)
                  for name in names] if isinstance(history, dict) else []
        valid = bool(usages) and all(item is not None for item in usages)
        started = min((datetime.fromisoformat(item['started_at']) for item in usages), default=None) if valid else None
        base = core.app.config.get('HAPP_PUBLIC_BASE_URL', f'https://{core.DOMAIN}')
        user = core.load_users()[device['owner']]
        path = url_for('happ_device_access', wg_name=device['wg_name'],
                       token=device_access_token(device, user))
        headers = build_headers(
            upload_bytes=sum(item['upload'] for item in usages) if valid else None,
            download_bytes=sum(item['download'] for item in usages) if valid else None,
            panel_base_url=base, device_path=path,
            usage_month=now.astimezone(ZoneInfo('Europe/Minsk')).strftime('%Y-%m'),
            usage_scope='sources' if comparison else 'device',
            usage_started_at=started.astimezone(ZoneInfo('Europe/Minsk')).date().isoformat()
            if started else None, comparison=bool(comparison),
            comparison_control=bool(comparison and len(comparison['configs']) == 5),
            trial_first_profile=trial_first_profile,
            safe_internet=device['safe_internet'] if family_protection_enabled() else None)
    except (ValueError, TypeError, KeyError, OSError):
        # Presentation settings must never make valid VPN configurations unavailable.
        return
    response.headers.update(headers)


@core.app.route('/device/<wg_name>/happ/access/<token>')
def happ_device_access(wg_name, token):
    """Read-only device details; a capability never creates an account session."""
    from flask import render_template

    from ..happ_device_access import device_access_token
    from ..happ_subscription_usage import read_monthly_usage
    from ..traffic import fmt_bytes, load_traffic
    from ..ui import icon

    allowed, retry = public_rate_limiter.consume('happ_device_access', client_ip(), 30, 60)
    if not allowed:
        return rate_limited_response(retry)
    with core._wireguard_lock:
        device, user = _pilot_device(wg_name, public=True)
        try:
            expected = device_access_token(device, user)
        except ValueError:
            abort(404)
        if (not re.fullmatch(r'[A-Za-z0-9_-]{43}', token)
                or not hmac.compare_digest(token, expected)):
            abort(404)
        now = datetime.now(UTC)
        local = now.astimezone(ZoneInfo('Europe/Minsk'))
        history = load_traffic()
        usage = read_monthly_usage(history.get(wg_name, {}), at=now) if isinstance(history, dict) else None
        subscription_url = _subscription_url(device, user, 'bundle')
        import_url = 'happ://add/' + subscription_url
        response = Response(render_template(
            'happ_device_access.html', device=device, usage=usage, device_label=device_label,
            family_protection_enabled=family_protection_enabled(),
            period=local.strftime('%m.%Y'),
            observed=datetime.fromisoformat(usage['started_at']).astimezone(
                ZoneInfo('Europe/Minsk')).strftime('%d.%m.%Y') if usage else None,
            subscription_url=subscription_url, import_url=import_url,
            qr=happ_pilot.qr_for_link(import_url), icon=icon, fmt_bytes=fmt_bytes,
            tr=lambda key: t(key, 'ru')), content_type='text/html; charset=utf-8')
        response.headers['X-Robots-Tag'] = 'noindex, nofollow, noarchive'
        return response


@core.app.route('/device/<wg_name>/happ/<mode>/download')
@approved_required
def download_happ_device(wg_name, mode):
    device, user = _pilot_device(wg_name)
    if not _valid_export_mode(device, mode):
        abort(404)
    try:
        _revision, rules = happ_pilot.get_rules(user['account_id'])
        return _response(device, mode, rules)
    except ValueError:
        return 'Happ configuration is unavailable.', 503


@core.app.route('/account/happ-rules', methods=['POST'])
@approved_required
def update_happ_rules():
    wg_name = request.form.get('wg_name', '')
    device, user = _pilot_device(wg_name)
    if device['owner'] != session.get('user'):
        abort(404)
    if happ_pilot.shared_rules_url():
        abort(403)
    mode = _mode(device)
    try:
        revisions = request.form.getlist('revision')
        values = request.form.getlist('rules')
        if len(revisions) != 1 or len(values) != 1 or not re.fullmatch(r'0|[1-9][0-9]{0,12}', revisions[0]):
            raise ValueError
        happ_pilot.save_rules(user['account_id'], values[0], int(revisions[0]))
        flash(t('happ_rules_saved', core._lang()), 'ok')
    except ValueError:
        flash(t('happ_rules_failed', core._lang()), 'error')
    return redirect(url_for('view_happ_device', wg_name=wg_name, mode=mode, section='settings'), code=303)


@core.app.route('/device/<wg_name>/happ/rotate', methods=['POST'])
@approved_required
def rotate_happ_subscription(wg_name):
    device, _user = _pilot_device(wg_name)
    mode = _mode(device)
    happ_pilot.rotate_subscription(wg_name)
    flash(t('happ_rotated', core._lang()), 'ok')
    return redirect(url_for('view_happ_device', wg_name=wg_name, mode=mode), code=303)


@core.app.route('/happ/sub/<wg_name>/<token>/<mode>')
def happ_subscription(wg_name, token, mode):
    _require_pilot()
    allowed, retry = public_rate_limiter.consume('happ_subscription', client_ip(), 60, 60)
    if not allowed:
        return rate_limited_response(retry)
    with core._wireguard_lock:
        device, user = _pilot_device(wg_name, public=True)
        if (not _valid_export_mode(device, mode)
                or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token)):
            abort(404)
        try:
            if not hmac.compare_digest(token, happ_pilot.subscription_token(device, user)):
                abort(404)
            _revision, rules = happ_pilot.get_rules(user['account_id'])
            return _response(device, mode, rules)
        except ValueError:
            return 'Happ configuration is unavailable.', 503
