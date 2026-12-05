import hmac

from flask import request

from ..device_plans import LEGACY_LIMITS, MONTHLY_PRICES
from ..core import TG_CHAT_ID, TG_WEBHOOK_SECRET, app, mutate_users
from ..telegram import (
    answer_callback,
    edit_tg_message,
    registration_message_lock,
    submit_background,
)


def _review_domain_request(request_id, decision, chat_id, message_id, kind='dns'):
    from .. import family_dns, family_dns_requests
    try:
        record = family_dns_requests.review(request_id, decision, 'Telegram', kind=kind)
    except (family_dns_requests.RequestError, family_dns.FamilyDnsError) as failure:
        if failure.code == 'busy':
            return
        expired = failure.code in {'not_found', 'ineligible', 'conflict'}
        target = 'списка VPN' if kind == 'smart' else 'DNS'
        text = ('⚠️ Заявка уже обработана или недоступна.' if expired else
                f'⚠️ Не удалось подтвердить изменение {target}. Заявка не одобрена. Повторите позже.')
        edit_tg_message(chat_id, message_id, text, remove_buttons=expired)
        return
    approved = record['status'] == 'approved'
    text = (f"{'✅ Одобрено' if approved else '❌ Отклонено'}: `{record['domain']}`\n"
            f"Пользователь: `{record['username']}`")
    if approved:
        text += ('\nДомен добавлен в общий список Умного VPN. Обновите подписку в Happ.'
                 if kind == 'smart' else '\nИсключение применяется ко всем с семейной защитой.')
    edit_tg_message(chat_id, message_id, text, remove_buttons=True)


def _authorized_webhook():
    supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    return bool(
        TG_WEBHOOK_SECRET
        and supplied
        and hmac.compare_digest(TG_WEBHOOK_SECRET, supplied)
    )


@app.route("/tg_webhook", methods=["POST"])
def tg_webhook():
    """Handle authenticated, one-time administrator approval callbacks."""
    if not _authorized_webhook():
        return "forbidden", 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return "invalid", 400
    callback = data.get("callback_query")
    if not isinstance(callback, dict):
        return "ok"

    callback_id = str(callback.get("id") or "")
    message = callback.get("message") if isinstance(callback.get("message"), dict) else {}
    chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
    actor = callback.get("from") if isinstance(callback.get("from"), dict) else {}
    chat_id = str(chat.get("id") or "")
    actor_id = str(actor.get("id") or "")
    if not TG_CHAT_ID or chat_id != str(TG_CHAT_ID) or actor_id != str(TG_CHAT_ID):
        return "forbidden", 403

    message_id = message.get("message_id")
    if type(message_id) is not int or message_id <= 0:
        return "invalid", 400
    parts = str(callback.get("data") or "").split(":")
    action = parts[0] if parts else ""
    if action in {'dns', 'smart'}:
        from ..account_policy import family_protection_enabled
        if action == 'dns' and not family_protection_enabled():
            answer_callback(callback_id, 'Семейная защита больше не используется.')
            return 'ok'
        if len(parts) != 3 or parts[1] not in {'approve', 'reject'}:
            answer_callback(callback_id, 'Неверное действие')
            return 'ok'
        queued = submit_background(_review_domain_request, parts[2], parts[1],
                                   chat_id, message.get('message_id'), action)
        answer_callback(callback_id, 'Проверяю заявку…' if queued else 'Сервис занят. Повторите позже.')
        return 'ok'
    token = parts[1] if len(parts) > 1 else ""
    if action not in {"approve", "reject"} or not token or len(parts) not in {2, 3}:
        answer_callback(callback_id, "Invalid action")
        return "ok"

    max_devices = None
    if action == "approve":
        if len(parts) != 3:
            answer_callback(callback_id, "Invalid limit")
            return "ok"
        try:
            max_devices = int(parts[2])
        except ValueError:
            max_devices = None
        max_devices = LEGACY_LIMITS.get(max_devices, max_devices)
        if max_devices not in MONTHLY_PRICES:
            answer_callback(callback_id, "Invalid limit")
            return "ok"

    def apply(users):
        match = next(
            (
                (username, user)
                for username, user in users.items()
                if user.get("role") != "admin"
                and not user.get("revoking")
                and not user.get("approved")
                and hmac.compare_digest(str(user.get("approval_token", "")), token)
            ),
            None,
        )
        if not match:
            return None
        username, user = match
        if action == "approve":
            user["approved"] = True
            user["max_devices"] = max_devices
            user.pop("approval_token", None)
        else:
            del users[username]
        return username

    username = mutate_users(apply)
    if not username:
        answer_callback(callback_id, "Already processed")
        return "ok"

    if action == "approve":
        limit = "∞" if max_devices == -1 else str(max_devices)
        answer_callback(callback_id, f"✅ {username} approved")
        text = f"✅ *Approved:* `{username}`\nDevice limit: {limit}"
    else:
        answer_callback(callback_id, f"❌ {username} rejected")
        text = f"❌ *Rejected:* `{username}` — account deleted"
    # An enrichment already in flight must finish before the final decision is displayed.
    with registration_message_lock(message_id):
        edit_tg_message(chat_id, message_id, text, remove_buttons=True)
    return "ok"
