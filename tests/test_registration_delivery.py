"""Ordering and idempotence of notification edits, using a local fake Telegram API."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from wg_panel import app, client_context, telegram
from wg_panel.routes import auth
from wg_panel.routes import telegram as webhook


@pytest.fixture
def delivery(monkeypatch):
    state = {"member": {"approval_token": "fixture"}}
    messages, jobs = [], []
    monkeypatch.setattr(auth, "load_users", lambda: state)
    monkeypatch.setattr(webhook, "mutate_users", lambda fn: fn(state))
    monkeypatch.setattr(webhook, "TG_CHAT_ID", "42")
    monkeypatch.setattr(webhook, "TG_WEBHOOK_SECRET", "fixture")
    monkeypatch.setattr(webhook, "answer_callback", lambda *_args: True)
    monkeypatch.setattr(telegram, "TG_TOKEN", "synthetic")
    monkeypatch.setattr(telegram, "TG_CHAT_ID", "42")
    monkeypatch.setattr(auth, "TG_CHAT_ID", "42")
    monkeypatch.setattr(telegram, "_telegram_api", lambda method, body, **kw:
                        messages.append((method, dict(body))) or {"message_id": 41})
    monkeypatch.setattr(auth, "submit_registration_detail", jobs.append)
    monkeypatch.setattr(client_context, "_geoip_cache", {})
    monkeypatch.setattr(client_context, "get_vpn_endpoint_ip", lambda: "")
    monkeypatch.setattr(client_context, "_cached_endpoint", lambda: "")
    return messages, jobs


def register():
    auth._registration_notification("member", "member_contact", "test time", "8.8.8.8", "test UA", "fixture")


def decide(action):
    data = {"callback_query": {"id": "test", "from": {"id": 42}, "data": action,
                               "message": {"message_id": 41, "chat": {"id": 42}}}}
    result = app.test_client().post("/tg_webhook", json=data,
                                    headers={"X-Telegram-Bot-Api-Secret-Token": "fixture"})
    assert result.status_code == 200


def test_pending_message_is_sent_before_slow_geo_then_edited(delivery, monkeypatch):
    entered, release = Event(), Event()
    def geo(_ip):
        entered.set()
        assert release.wait(3)
        return {"country": "Example"}

    monkeypatch.setattr(client_context, "lookup_ip_geo", geo)
    messages, jobs = delivery
    register()
    with ThreadPoolExecutor(max_workers=1) as pool:
        edit = pool.submit(jobs[0])
        assert entered.wait(3)
        assert [method for method, _ in messages] == ["sendMessage"]
        assert messages[0][1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == "approve:fixture:4"
        release.set()
        edit.result(3)
    assert [method for method, _ in messages] == ["sendMessage", "editMessageText"]
    assert messages[-1][1]["message_id"] == 41 and "Example" in messages[-1][1]["text"]
    assert messages[-1][1]["reply_markup"] == messages[0][1]["reply_markup"]


@pytest.mark.parametrize("action", ["approve:fixture:3", "reject:fixture"])
@pytest.mark.parametrize("before", [True, False])
def test_final_decision_wins_in_both_edit_orders(delivery, monkeypatch, action, before):
    messages, jobs = delivery
    monkeypatch.setattr(client_context, "lookup_ip_geo", lambda _: {"country": "Example"})
    register()
    if before:
        jobs[0]()
    decide(action)
    if not before:
        jobs[0]()
    previous = list(messages)
    decide(action)
    assert messages == previous
    assert messages[-1][0] == "editMessageText"
    assert messages[-1][1]["message_id"] == 41 and messages[-1][1]["reply_markup"]["inline_keyboard"] == []
    assert ("Approved" if action.startswith("approve") else "Rejected") in messages[-1][1]["text"]
    assert sum(method == "sendMessage" for method, _ in messages) == 1


@pytest.mark.parametrize("cached", [False, True])
def test_unchanged_or_failed_lookup_never_sends_twice(delivery, monkeypatch, cached):
    import time
    geo = {"country": "Example"} if cached else {}
    if cached:
        client_context._geoip_cache["8.8.8.8"] = {"time": time.time(), "data": geo}
    monkeypatch.setattr(client_context, "lookup_ip_geo", lambda _: geo)
    messages, jobs = delivery
    register()
    jobs[0]()
    assert [m for m, _ in messages] == ["sendMessage"]
    assert ("Example" in messages[0][1]["text"]) == cached


def test_inflight_enrichment_finishes_before_final_edit(delivery, monkeypatch):
    messages, jobs = delivery
    editing, release, answered = Event(), Event(), Event()
    monkeypatch.setattr(client_context, "lookup_ip_geo", lambda _: {"country": "Example"})
    original = telegram._telegram_api
    def api(method, body, **kwargs):
        if method == "editMessageText" and "Example" in body["text"]:
            editing.set()
            assert release.wait(3)
        return original(method, body, **kwargs)
    monkeypatch.setattr(telegram, "_telegram_api", api)
    monkeypatch.setattr(webhook, "answer_callback", lambda *_args: answered.set())
    register()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(jobs[0])
        assert editing.wait(3)
        final = pool.submit(decide, "reject:fixture")
        assert answered.wait(3)
        release.set()
        first.result(3)
        final.result(3)
    assert [m for m, _ in messages] == ["sendMessage", "editMessageText", "editMessageText"]
    assert messages[-1][1]["reply_markup"]["inline_keyboard"] == []


def test_failed_optional_edit_does_not_send_new_message(delivery, monkeypatch):
    messages, jobs = delivery
    monkeypatch.setattr(client_context, "lookup_ip_geo", lambda _: {"country": "Example"})
    register()
    monkeypatch.setattr(auth, "edit_tg_message", lambda *_a, **_kw: False)
    jobs[0]()
    assert [m for m, _ in messages] == ["sendMessage"]
