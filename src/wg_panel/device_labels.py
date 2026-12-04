"""Display labels for devices whose provisioning names must stay stable."""

import hmac
import json
import os
import re
import unicodedata

from .core import app
from .traffic import mutate_device_meta

MAX_DEVICE_LABEL_LENGTH = 15
_STORED_LABEL_LIMIT = 64  # Older display names can still appear in saved metadata.
_INVALID_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def device_label(device):
    """Return the current label, including for records created before renaming."""
    return device.get("display_label") or device["device"]


def valid_new_device_name(name):
    return len(name) <= MAX_DEVICE_LABEL_LENGTH and re.fullmatch(
        r"[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?", name
    ) is not None


def validate_device_label(value, *, max_length=_STORED_LABEL_LIMIT):
    if any(unicodedata.category(character) in _INVALID_CATEGORIES for character in value):
        return None
    label = value.strip()
    # Count as the HTML maxlength does, including two units for astral characters.
    if 1 <= len(label.encode("utf-16-le")) // 2 <= max_length:
        return label
    return None


def rename_revision(device, owner, csrf):
    """Bind the rendered form to this config instance, account and current label."""
    from .wireguard import _config_path

    name = device["wg_name"]
    path = _config_path(name)
    if not path:
        return None
    try:
        config = os.stat(path)
    except OSError:
        return None
    key = app.secret_key
    if isinstance(key, str):
        key = key.encode()
    message = json.dumps([
        "device-rename-v1", csrf, name, device["owner"], owner["account_id"],
        owner.get("session_version", 1), device["device"], device_label(device),
        config.st_dev, config.st_ino, config.st_mtime_ns, config.st_ctime_ns, config.st_size,
    ], separators=(",", ":")).encode()
    return hmac.digest(key, message, "sha256").hex()


def save_device_label(wg_name, label):
    """Update presentation metadata within the caller's lifecycle transaction."""
    def update(records):
        record = records[wg_name]
        if label == record["device"]:
            record.pop("display_label", None)
        else:
            record["display_label"] = label

    mutate_device_meta(update)
