"""Resolve the current public Happ desktop release without serving installers."""

import json
import re
from http.client import HTTPException
from threading import Lock
from time import monotonic
from urllib.request import Request, urlopen

RELEASES = "https://github.com/Happ-proxy/happ-desktop/releases/"
LATEST_API = "https://api.github.com/repos/Happ-proxy/happ-desktop/releases/latest"
_lock = Lock()
_expires = 0.0
_release = {}


def _windows_assets():
    request = Request(LATEST_API, headers={"Accept": "application/vnd.github+json",
                                          "User-Agent": "Kabagun-VPN-install-guide"})
    with urlopen(request, timeout=3) as response:
        release = json.loads(response.read(262144))
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,99}", tag):
        raise ValueError("Unexpected release")
    uploaded = {asset["name"]: asset.get("browser_download_url") for asset in release["assets"]
                if asset.get("state") == "uploaded"}
    links = {}
    for arch in ("x64", "arm64"):
        name = f"setup-Happ.{arch}.exe"
        url = f"{RELEASES}download/{tag}/{name}"
        if uploaded.get(name) == url:
            links[arch] = url
    return {"tag": tag, "links": links}


def latest_windows_assets():
    global _release, _expires
    with _lock:
        if monotonic() >= _expires:
            try:
                _release = _windows_assets()
                _expires = monotonic() + 300
            except (OSError, HTTPException, TypeError, KeyError, ValueError):
                # The rendered links already point at GitHub's latest release.
                _release = {}
                _expires = monotonic() + 60
        return _release
