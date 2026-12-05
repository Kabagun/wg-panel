import hmac
import logging
import secrets

from flask import Response, flash, redirect, request, session, url_for

from .. import core, happ_pilot, happ_shared_rules, smart_vpn_catalog
from ..account_policy import account_safe_internet_locked, effective_safe_internet
from ..auth import approved_required
from ..connection_config import connection_details
from ..core import _lang, _now, _wireguard_lock, app, load_users
from ..device_cleanup import cleanup_estimates
from ..device_plans import DEFAULT_DEVICE_LIMIT
from ..device_labels import (
    MAX_DEVICE_LABEL_LENGTH,
    device_label,
    rename_revision,
    save_device_label,
    valid_new_device_name,
    validate_device_label,
)
from ..happ_config import MODES
from ..happ_peers import is_internal
from ..i18n import t
from ..security import csrf_token
from ..telegram import send_telegram
from ..ui import render_page
from ..wireguard import (
    begin_device_deletion,
    client_name,
    create_device,
    delete_device_confirmed,
    find_device_by_label,
    get_config,
    get_device,
    get_user_devices,
    qr_svg_b64,
    set_account_safe_internet,
)
from .family_dns import family_protection_required

logger = logging.getLogger(__name__)


@app.route("/dashboard")
@approved_required
def dashboard():
    username = session["user"]
    user = load_users().get(username, {})
    account_locked = account_safe_internet_locked(username)
    device_names = get_user_devices(username)
    max_devices = user.get("max_devices", DEFAULT_DEVICE_LIMIT)
    devices = []
    cleanup_devices = {}
    for name in device_names:
        wg_name = client_name(username, name)
        metadata = get_device(wg_name) or {}
        if metadata.get('happ_transport_internal'):
            continue
        cleanup_devices[wg_name] = metadata
        devices.append({
            "device": device_label(metadata) if metadata else name,
            "wg_name": wg_name,
            "safe_internet": effective_safe_internet(metadata) or account_locked,
            "deletion_protected": bool(metadata.get("deletion_protected")),
            "happ_pilot": metadata.get('happ_pilot') is True,
        })
    used = len(devices)
    return render_page(
        "dashboard.html", "ui_devices", devices=devices, cleanup=cleanup_estimates(cleanup_devices, user),
        max_devices=max_devices,
        limit_text=t("dash_unlim", _lang()) if max_devices == -1 else str(max_devices),
        available="∞" if max_devices == -1 else max(0, max_devices - used),
        can_add=not user.get("paused") and (max_devices == -1 or used < max_devices),
        paused=bool(user.get("paused")), pause_pending=bool(user.get("pause_pending")),
        protected_count=sum(device["safe_internet"] for device in devices),
        account_locked=account_locked,
    )


@app.route("/add", methods=["GET", "POST"])
@approved_required
def add_device():
    username = session["user"]
    user = load_users().get(username, {})
    max_devices = user.get("max_devices", DEFAULT_DEVICE_LIMIT)
    values = (request.form.getlist('client_app') if request.method == 'POST'
              else request.args.getlist('client_app'))
    if len(values) > 1:
        return 'Invalid client', 400
    selected_client = values[0] if values else ('wireguard' if request.method == 'POST' else None)
    if selected_client not in {None, 'wireguard', 'happ'}:
        return 'Invalid client', 400
    if selected_client == 'happ' and not happ_pilot.available_for_user(user):
        return 'Access denied', 403

    if request.method == "POST":
        device = request.form.get("device", "").strip().lower()
        if not valid_new_device_name(device):
            flash(t("flash_add_invalid", _lang()), "error")
        else:
            client_app = selected_client
            # Classic creation is idempotent. Keep the existence snapshot in
            # the same lifecycle transaction so retries cannot notify twice.
            with _wireguard_lock:
                existing = find_device_by_label(username, device)
                if existing:
                    flash(t("device_name_existing", _lang()), "ok")
                    return redirect(url_for("view_device", wg_name=existing))
                is_new = device not in get_user_devices(username)
                if client_app == 'happ':
                    ok, wg_name, error = happ_pilot.create_pilot_device(username, device)
                elif client_app == 'wireguard':
                    ok, wg_name, error = create_device(username, device)
                else:
                    return 'Invalid client', 400
            if ok:
                if is_new:
                    client_label = 'Happ' if client_app == 'happ' else 'WireGuard (WG)'
                    send_telegram(
                        "📱 *Device added*\n\n"
                        f"👤 User: `{username}`\n"
                        f"🔌 Device: `{device}`\n"
                        f"🔗 Type: {client_label}\n"
                        f"🕐 Time: {_now()}",
                        silent=True,
                    )
                return redirect(url_for('view_happ_device' if client_app == 'happ'
                                        else 'view_device', wg_name=wg_name))
            if error == "Device limit reached":
                flash(t("flash_add_limit", _lang()).format(n=max_devices), "error")
            elif client_app == 'happ':
                flash(t("device_name_taken" if error == "already_exists" else "happ_create_failed", _lang()), "error")
            else:
                flash(f"Failed to create device: {error}", "error")

    route_services = []
    if not selected_client and happ_pilot.available_for_user(user):
        try:
            rules = happ_shared_rules.load_snapshot(core.DATA_DIR, happ_pilot.shared_rules_url())
        except (OSError, ValueError):
            pass  # The diagram uses a generic listed site when the catalog is unavailable.
        else:
            route_services = smart_vpn_catalog.preview_services(rules["rules"])
    return render_page("add_device.html", "ui_add", selected_client=selected_client, route_services=route_services,
                       device_name_limit=MAX_DEVICE_LABEL_LENGTH,
                       account_locked=account_safe_internet_locked(username))


def _authorized_device(wg_name):
    username = session["user"]
    user = load_users().get(username, {})
    device = get_device(wg_name)
    if not device or is_internal(device):
        return None, user
    if user.get("role") != "admin" and device["owner"] != username:
        return None, user
    return device, user


def _rename_allowed(device, owner, actor):
    return (
        owner.get("approved") and owner.get("account_id")
        and not any(owner.get(flag) or actor.get(flag)
                    for flag in ("paused", "pause_pending", "revoking"))
        and not any(device.get(flag) for flag in (
            "happ_transport_deleting", "happ_transport_provisioning",
        ))
        and (device.get("happ_pilot") is not True or (
            happ_pilot.available_for_user(owner) and not device.get("deletion_protected")
            and device.get("vpn_type", "wireguard") == "wireguard"
        ))
    )


def device_rename_context(device, owner, actor=None):
    if actor is None:
        actor = load_users().get(session["user"], {})
    revision = (rename_revision(device, owner, csrf_token())
                if _rename_allowed(device, owner, actor) else None)
    return {"rename_revision": revision, "rename_label_limit": MAX_DEVICE_LABEL_LENGTH}


@app.route("/device/<wg_name>")
@approved_required
def view_device(wg_name):
    device, actor = _authorized_device(wg_name)
    if not device:
        flash("Device not found or access denied.", "error")
        return redirect(url_for("dashboard"))
    if device.get('happ_pilot') is True:
        return redirect(url_for('view_happ_device', wg_name=wg_name))
    config = get_config(wg_name)
    if not config:
        flash("Device not found.", "error")
        return redirect(url_for("dashboard"))

    owner = actor if device["owner"] == session["user"] else load_users().get(device["owner"], {})
    return render_page(
        "device.html", "ui_devices", device=device, wg_name=wg_name,
        config=config, qr=qr_svg_b64(wg_name),
        connection=connection_details(config, include_public_key=True),
        owner_paused=bool(owner.get("paused")), owner_pause_pending=bool(owner.get("pause_pending")),
        **device_rename_context(device, owner, actor),
    )


@app.route("/device/<wg_name>/rename", methods=["POST"])
@approved_required
def rename_device(wg_name):
    # approved_required holds the device lifecycle lock through authorization and persistence.
    device, actor = _authorized_device(wg_name)
    owner = load_users().get(device["owner"], {}) if device else {}
    if not device or not _rename_allowed(device, owner, actor):
        flash(t("device_rename_unavailable", _lang()), "error")
        return redirect(url_for("dashboard"), code=303)

    view = "view_happ_device" if device.get("happ_pilot") is True else "view_device"
    view_args = {"wg_name": wg_name}
    mode = request.form.get("mode")
    if view == "view_happ_device" and mode in MODES:
        view_args["mode"] = mode
    revisions = request.form.getlist("rename_revision")
    labels = request.form.getlist("display_label")
    expected = rename_revision(device, owner, csrf_token())
    label = validate_device_label(labels[0], max_length=MAX_DEVICE_LABEL_LENGTH) if len(labels) == 1 else None
    if (not expected or len(revisions) != 1
            or not hmac.compare_digest(expected.encode("ascii"), revisions[0].encode("utf-8"))):
        feedback = "device_rename_stale"
    elif label is None:
        feedback = "device_rename_invalid"
    elif label != device_label(device) and find_device_by_label(device["owner"], label, exclude=wg_name):
        feedback = "device_name_taken"
    else:
        try:
            if label != device_label(device):
                save_device_label(wg_name, label)
        except (OSError, ValueError):
            logger.exception("Could not save device label for %s", wg_name)
            feedback = "device_rename_failed"
        else:
            flash(t("device_rename_success", _lang()), "ok")
            return redirect(url_for(view, **view_args), code=303)

    flash(t(feedback, _lang()), "error")
    return redirect(url_for(view, **view_args, rename="1"), code=303)


@app.route("/device/<wg_name>/safe-internet", methods=["POST"])
@family_protection_required
@approved_required
def update_device_safe_internet(wg_name):
    device, _user = _authorized_device(wg_name)
    if not device:
        flash("Device not found or access denied.", "error")
        return redirect(url_for("dashboard"))

    _update_account_safe_internet(device["owner"])
    return redirect(url_for("view_device", wg_name=wg_name))


def _update_account_safe_internet(owner):
    """Both entry points activate owner policy; neither accepts an override."""
    enabled = request.form.get("safe_internet") == "on"
    confirmed = request.form.get("safe_internet_confirmed") == "on"
    if not enabled:
        flash(t("flash_safe_locked", _lang()), "error")
    elif not account_safe_internet_locked(owner) and not confirmed:
        flash(t("flash_safe_confirmation", _lang()), "error")
    elif set_account_safe_internet(owner, confirmed=confirmed):
        flash(t("flash_safe_account_on", _lang()), "ok")
    else:
        flash(t("flash_safe_error", _lang()), "error")


@app.route("/account/safe-internet", methods=["POST"])
@family_protection_required
@approved_required
def update_account_safe_internet():
    _update_account_safe_internet(session["user"])
    return redirect(url_for("dashboard"))


@app.route("/device/<wg_name>/download")
@approved_required
def download_device(wg_name):
    device, _user = _authorized_device(wg_name)
    if not device:
        return "Access denied", 403
    config = get_config(wg_name)
    if not config:
        return "Device not found", 404
    response = Response(config, mimetype="application/octet-stream")
    response.headers.set("Content-Disposition", "attachment", filename=f"{device['device']}.conf")
    return response


def _deletion_actor():
    # This session-specific random value also separates browser sessions for
    # the same account. Authentication and CSRF rotations invalidate consent.
    if not session.get("_device_delete_session"):
        session["_device_delete_session"] = secrets.token_urlsafe(32)
    return (
        session["user"], session.get("account_id"), session.get("session_version"),
        csrf_token(), session["_device_delete_session"],
    )


def _delete_return_to(user):
    source = request.form if request.method == "POST" else request.args
    return "admin" if user.get("role") == "admin" and source.get("return_to") == "admin" else ""


@app.route("/device/<wg_name>/delete/confirm")
@approved_required
def confirm_device_deletion(wg_name):
    device, user = _authorized_device(wg_name)
    if not device:
        flash("Device not found or access denied.", "error")
        return redirect(url_for("dashboard"))
    return_to = _delete_return_to(user)
    nonce = begin_device_deletion(wg_name, _deletion_actor())
    if not nonce:
        flash(t("delete_confirmation_invalid", _lang()), "error")
        return redirect(url_for("dashboard"))
    cancel_url = (
        url_for("admin_devices") if return_to == "admin"
        else url_for("view_device", wg_name=wg_name)
    )
    return render_page(
        "delete_device.html", "delete_title", device=device, wg_name=wg_name,
        challenge=nonce, return_to=return_to, cancel_url=cancel_url,
    )


@app.route("/device/<wg_name>/delete", methods=["POST"])
@approved_required
def delete_device_route(wg_name):
    device, user = _authorized_device(wg_name)
    if not device:
        flash("Device not found or access denied.", "error")
        return redirect(url_for("dashboard"))

    ok, error = delete_device_confirmed(
        wg_name, _deletion_actor(), request.form.get("challenge", ""),
        confirmed=request.form.get("confirmed") == "on",
        typed_name=request.form.get("typed_name", ""),
    )
    if not ok:
        if error == "Deletion confirmation is invalid or expired":
            flash(t("delete_confirmation_invalid", _lang()), "error")
        else:
            flash(t("delete_failed", _lang()), "error")
        return redirect(url_for("confirm_device_deletion", wg_name=wg_name,
                                return_to=_delete_return_to(user)), code=303)
    else:
        send_telegram(
            "🗑️ *Device removed*\n\n"
            f"👤 By: `{session['user']}`\n"
            f"🔌 Device: `{device['device']}`\n"
            f"🕐 Time: {_now()}",
            silent=True,
        )
        flash(t("delete_success", _lang()).format(device=device["device"]), "ok")

    if user.get("role") == "admin" and request.form.get("return_to") == "admin":
        return redirect(url_for("admin_devices"))
    return redirect(url_for("dashboard"))
