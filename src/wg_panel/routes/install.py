"""Official VPN downloads for device pages and redirects for saved guide links."""

import re

from flask import abort, jsonify, redirect, request, session, url_for

from .. import happ_pilot
from ..auth import approved_required, login_required
from ..core import app, load_users
from ..happ_downloads import RELEASES, latest_windows_assets
from .devices import _authorized_device

PLATFORMS = {
    "ios": "iPhone / iPad", "android": "Android", "windows": "Windows",
    "macos": "macOS", "linux": "Linux",
}
HAPP_RELEASE = RELEASES + "latest/download/"
HAPP_STORE = "https://apps.apple.com/app/id6504287215"
HAPP_ANDROID = "https://github.com/Happ-proxy/happ-android/releases/latest/download/Happ.apk"
DOWNLOADS = {
    "wireguard": {
        "ios": ("guide_app_store", "https://apps.apple.com/app/wireguard/id1441195209"),
        "android": ("guide_google_play", "https://play.google.com/store/apps/details?id=com.wireguard.android"),
        "windows": ("guide_installer", "https://download.wireguard.com/windows-client/wireguard-installer.exe"),
        "macos": ("guide_app_store", "https://apps.apple.com/app/wireguard/id1451685025"),
        "linux": ("guide_linux_wg", "https://www.wireguard.com/install/"),
    },
    "happ": {
        "ios": ("guide_app_store", HAPP_STORE),
        "android": ("guide_universal_apk", HAPP_ANDROID),
        "windows": ("guide_installer_x64", HAPP_RELEASE + "setup-Happ.x64.exe"),
        "macos": ("guide_app_store", HAPP_STORE),
        "linux": ("guide_linux_happ", "https://www.happ.su/main/"),
    },
}
WINDOWS_7_AGENT = re.compile(r"\bWindows (?:NT 6\.1(?:\.\d+)*|7)(?=$|[\s;)])", re.IGNORECASE)


def _platform_from_browser():
    hint = request.headers.get("Sec-CH-UA-Platform", "").strip('"').lower()
    agent = request.user_agent.string.lower()
    if "macintosh" in agent and "mobile/" in agent:
        return "ios"
    if hint in PLATFORMS:
        return hint
    if "cros" in agent or hint == "chrome os":
        return None
    for marker, platform in (("android", "android"), ("iphone", "ios"), ("ipad", "ios"),
                             ("windows", "windows"), ("macintosh", "macos"), ("linux", "linux")):
        if marker in agent:
            return platform
    return None


def _windows_architecture(browser_platform):
    if browser_platform != "windows":
        return None
    architecture = request.headers.get("Sec-CH-UA-Arch", "").strip('"').lower()
    bitness = request.headers.get("Sec-CH-UA-Bitness", "").strip('"')
    if bitness == "32" and architecture in {"x86", "arm"}:
        return "unsupported"
    if bitness == "64":
        return {"x86": "x64", "arm": "arm64"}.get(architecture)
    # Chromium's reduced Windows User-Agent identifies even ARM64 as x64.
    if not (architecture or bitness) and any(
        marker in request.user_agent.string.lower() for marker in ("arm64", "aarch64")
    ):
        return "arm64"
    return None


@app.template_global()
def device_installer(client):
    """Choose an official download for the selected system or the visiting browser."""
    browser_platform = _platform_from_browser()
    platform = request.args.get("platform", browser_platform)
    if platform not in PLATFORMS:
        platform = None
    return {
        "platform": platform, "platforms": PLATFORMS, "downloads": DOWNLOADS[client],
        "browser_platform": browser_platform, "windows_architecture": _windows_architecture(browser_platform),
        "wireguard_windows_7": (
            client == "wireguard" and browser_platform == "windows"
            and bool(WINDOWS_7_AGENT.search(request.user_agent.string))
        ),
        "happ_release": HAPP_RELEASE,
    }


@app.get("/help/install/happ-release.json")
@login_required
def happ_install_release():
    if not happ_pilot.available_for_user(load_users().get(session["user"], {})):
        abort(403)
    return jsonify(latest_windows_assets())


@app.get("/help/install")
@approved_required
def install_guide():
    user = load_users()[session["user"]]
    can_use_happ = happ_pilot.available_for_user(user)
    client = request.args.get("client_app", "happ" if can_use_happ else "wireguard")
    platform = request.args.get("platform", _platform_from_browser())
    if client not in DOWNLOADS or (platform is not None and platform not in PLATFORMS):
        abort(404)
    if client == "happ" and not can_use_happ:
        abort(403)

    device_name = request.args.get("device")
    setup = request.args.get("setup") == "1" and not user.get("paused")
    if device_name:
        device, _actor = _authorized_device(device_name)
        if not device or bool(device.get("happ_pilot")) != (client == "happ"):
            abort(404)
        return redirect(url_for("view_happ_device" if client == "happ" else "view_device",
                                wg_name=device_name, platform=platform))
    if setup:
        return redirect(url_for("add_device", client_app=client))
    return redirect(url_for("dashboard"))
