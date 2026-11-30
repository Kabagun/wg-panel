import json
import logging
import os
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from time import monotonic

from . import core
from .core import DOMAIN, TG_CHAT_ID, TG_TOKEN, TG_WEBHOOK_SECRET

_logger = logging.getLogger(__name__)
_detail_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="wg-panel-registration-detail")
_detail_slots = threading.BoundedSemaphore(16)
_message_locks = tuple(threading.Lock() for _ in range(16))


@contextmanager
def registration_message_lock(message_id):
    """Serialize optional and final edits to one message without locking account data."""
    stripe = int(message_id) % len(_message_locks)
    with _message_locks[stripe]:
        if core.fcntl is None:
            yield
            return
        core.ensure_private_dir(core.DATA_DIR)
        fd = os.open(os.path.join(core.DATA_DIR, f"tg-review-{stripe}.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            core.fcntl.flock(fd, core.fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


_EXECUTOR_WORKERS = 4
_EXECUTOR_QUEUE = 64
_executor = ThreadPoolExecutor(max_workers=_EXECUTOR_WORKERS, thread_name_prefix="wg-panel-bg")
_executor_slots = threading.BoundedSemaphore(_EXECUTOR_WORKERS + _EXECUTOR_QUEUE)


def telegram_configured(require_chat=True):
    if not TG_TOKEN:
        return False
    return bool(TG_CHAT_ID) if require_chat else True


def submit_background(function, *args, **kwargs):
    """Submit bounded background work; return False when backpressure is active."""
    return _submit(_executor, _executor_slots, "primary", function, args, kwargs)


def submit_registration_detail(function, *args):
    return _submit(_detail_executor, _detail_slots, "detail", function, args, {})


def _submit(executor, slots, lane, function, args, kwargs):
    queued = monotonic()
    if not slots.acquire(blocking=False):
        _logger.warning("notification_queue lane=%s result=full", lane)
        return False

    def execute():
        print(f"notification_queue lane={lane} wait_ms={(monotonic() - queued) * 1000:.1f}", flush=True)
        return function(*args, **kwargs)

    try:
        future = executor.submit(execute)
    except RuntimeError:
        slots.release()
        return False

    def completed(done):
        slots.release()
        if not done.cancelled() and (error := done.exception()) is not None:
            _logger.error("background_error type=%s", type(error).__name__)

    future.add_done_callback(completed)
    return True


def _telegram_api(method, payload, timeout=10):
    if not telegram_configured(require_chat=False):
        return None
    url = f"https://api.telegram.org/bot{TG_TOKEN}/{method}"
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    start = monotonic()
    ok = False
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(128 * 1024 + 1)
        if len(raw) > 128 * 1024:
            raise ValueError("Telegram response exceeded 128 KiB")
        decoded = json.loads(raw.decode("utf-8"))
        if decoded.get("ok") is not True:
            raise ValueError(f"Telegram API rejected {method}")
        ok = True
        return decoded.get("result")
    except (OSError, TimeoutError, ValueError, json.JSONDecodeError, urllib.error.URLError) as exc:
        _logger.warning("telegram_error method=%s type=%s", method, type(exc).__name__)
        return None
    finally:
        print(f"telegram_api method={method} ok={ok} duration_ms={(monotonic() - start) * 1000:.1f}", flush=True)


def send_telegram_sync(text, silent=False, parse_mode="Markdown", buttons=None):
    """Send one administrator message and return whether Telegram acknowledged it."""
    return _send_message(text, silent, parse_mode, buttons) is not None


def send_registration_message(text, buttons):
    result = _send_message(text, False, "Markdown", buttons)
    message_id = result.get("message_id") if isinstance(result, dict) else None
    return message_id if type(message_id) is int and message_id > 0 else None


def _send_message(text, silent, parse_mode, buttons):
    if not telegram_configured():
        return None
    payload = {
        "chat_id": TG_CHAT_ID,
        "text": text,
        "disable_notification": bool(silent),
        "disable_web_page_preview": True,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode
    if buttons:
        payload["reply_markup"] = {"inline_keyboard": buttons}
    return _telegram_api("sendMessage", payload)


def send_telegram(text, silent=False, *, parse_mode="Markdown"):
    """Queue one Telegram message without creating unbounded threads."""
    if not telegram_configured():
        return False
    return submit_background(send_telegram_sync, text, silent, parse_mode)


def send_telegram_buttons(text, buttons):
    """Queue one Markdown Telegram message with an inline keyboard."""
    if not telegram_configured():
        return False
    return submit_background(send_telegram_sync, text, False, "Markdown", buttons)


def answer_callback(callback_id, text=""):
    if not telegram_configured(require_chat=False):
        return False
    return _telegram_api(
        "answerCallbackQuery",
        {"callback_query_id": callback_id, "text": text},
        timeout=5,
    ) is not None


def edit_tg_message(chat_id, message_id, text, *, remove_buttons=False, buttons=None):
    if not telegram_configured(require_chat=False):
        return False
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text,
        "parse_mode": "Markdown",
        "disable_web_page_preview": True,
    }
    if remove_buttons:
        payload['reply_markup'] = {'inline_keyboard': []}
    elif buttons is not None:
        payload["reply_markup"] = {"inline_keyboard": buttons}
    return _telegram_api('editMessageText', payload, timeout=5) is not None


def set_tg_webhook():
    """Register an authenticated callback-only Telegram webhook."""
    if not telegram_configured(require_chat=False) or DOMAIN == "localhost":
        return False
    if not TG_WEBHOOK_SECRET:
        print("[TG WEBHOOK] WG_PANEL_TELEGRAM_WEBHOOK_SECRET is required", file=sys.stderr, flush=True)
        return False
    return _telegram_api(
        "setWebhook",
        {
            "url": f"https://{DOMAIN}/tg_webhook",
            "secret_token": TG_WEBHOOK_SECRET,
            "allowed_updates": ["callback_query"],
            "drop_pending_updates": False,
        },
    ) is not None
