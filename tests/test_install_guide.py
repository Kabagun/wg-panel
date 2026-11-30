"""Official app downloads live with the device, including old bookmarked guide links."""

import shutil
import subprocess
from pathlib import Path

import pytest
from test_add_device_ui import browser, enable_member, runtime  # noqa: F401
from test_dashboard import DashboardHTML
from test_device_rename import CLASSIC, PILOT
from test_device_rename import browser as device_browser
from test_device_rename import runtime as device_runtime  # noqa: F401


@pytest.mark.parametrize("client,agent,platform,url", [
    ("happ", "Windows NT 10.0", "windows",
     "https://github.com/Happ-proxy/happ-desktop/releases/latest/download/setup-Happ.x64.exe"),
    ("happ", "iPhone OS", "ios", "https://apps.apple.com/app/id6504287215"),
    ("happ", "Linux; Android", "android", "https://github.com/Happ-proxy/happ-android/releases/latest/download/Happ.apk"),
    ("wireguard", "Macintosh", "macos", "https://apps.apple.com/app/wireguard/id1451685025"),
    ("wireguard", "Linux", "linux", "https://www.wireguard.com/install/"),
])
@pytest.mark.parametrize("lang", ["ru", "en"])
@pytest.mark.usefixtures("device_runtime")
def test_device_system_download_and_switch(client, agent, platform, url, lang):
    path = f"/device/{PILOT}/happ" if client == "happ" else f"/device/{CLASSIC}"
    response = device_browser().get(path, headers={"Accept-Language": lang, "User-Agent": agent})
    assert response.status_code == 200
    doc = DashboardHTML(response.get_data(as_text=True))
    downloads, = [n for n in doc.nodes if "data-platform-downloads" in n["attrs"]]
    links = [n for n in doc.within(downloads) if n in doc.with_class("device-app-download")]
    assert links[0]["attrs"]["href"] == url
    if client == "happ" and platform == "windows":
        assert [n["attrs"]["data-happ-installer"] for n in links] == ["x64", "arm64"]
        assert links[1]["attrs"]["href"].endswith("/latest/download/setup-Happ.arm64.exe")
        assert links[0]["attrs"]["class"] == links[1]["attrs"]["class"]
    else:
        assert len(links) == 1
    assert all(link["attrs"]["referrerpolicy"] == "origin" and "target" not in link["attrs"] for link in links)
    assert not doc.with_class("installer-system")
    assert all(("button" in link["attrs"]["class"].split()) == (client == "happ") for link in links)
    if client == "happ" and platform == "android":
        assert "Happ.apk" in response.get_data(as_text=True) and "com.happproxy" not in response.get_data(as_text=True)
    assert not any(n["attrs"].get("href", "").startswith("/help/install") for n in doc.nodes)


@pytest.mark.parametrize("agent,platform_hint,legacy", [
    ("Mozilla/5.0 (Windows NT 6.1; Win64; x64)", None, True),
    ("Windows 7", '"Windows"', True),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", None, False),
    ("Windows NT 6.3", None, False),
    ("Windows NT 6.10", None, False),
    ("Windows", None, False),
    ("Mozilla/5.0", '"Windows"', False),
    ("Mozilla/5.0", None, False),
    ("Mozilla/5.0 (X11; Linux x86_64)", None, False),
    ("Windows NT 6.1", '"Android"', False),
])
@pytest.mark.usefixtures("device_runtime")
def test_wireguard_legacy_downloads_require_a_windows_7_browser(agent, platform_hint, legacy):
    headers = {"User-Agent": agent}
    if platform_hint:
        headers["Sec-CH-UA-Platform"] = platform_hint
    page = device_browser().get(f"/device/{CLASSIC}?platform=windows", headers=headers)
    assert page.status_code == 200
    doc = DashboardHTML(page.get_data(as_text=True))
    downloads, = [node for node in doc.nodes if "data-platform-downloads" in node["attrs"]]
    links = [node["attrs"]["href"] for node in doc.within(downloads) if node["tag"] == "a"]
    installer_host = "https://download.wireguard.com/windows-client/"
    expected = [installer_host + "wireguard-installer.exe"]
    if legacy:
        expected.extend(installer_host + name for name in (
            "wireguard-amd64-0.5.3.msi", "wireguard-x86-0.5.3.msi",
        ))
    assert links == expected
    assert bool(doc.with_class("legacy-installers")) is legacy
    if not legacy:
        assert all(".msi" not in node["attrs"].get("href", "") for node in doc.nodes)


@pytest.mark.parametrize("agent,extra_headers,recommended", [
    ("Windows NT 10.0; Win64; x64", {}, None),
    ("Windows NT 10.0; Win64; x64", {"Sec-CH-UA-Arch": '"arm"', "Sec-CH-UA-Bitness": '"64"'}, "arm64"),
    ("Windows NT 10.0; Win64; x64", {"Sec-CH-UA-Arch": '"x86"', "Sec-CH-UA-Bitness": '"64"'}, "x64"),
    ("Windows NT 10.0; ARM64", {}, "arm64"),
    ("Windows NT 10.0", {"Sec-CH-UA-Arch": '"arm"', "Sec-CH-UA-Bitness": '"32"'}, "unsupported"),
    ("Linux; x86_64", {"Sec-CH-UA-Arch": '"x86"', "Sec-CH-UA-Bitness": '"64"'}, None),
])
@pytest.mark.usefixtures("device_runtime")
def test_windows_architecture_hides_incompatible_downloads(agent, extra_headers, recommended):
    page = device_browser().get(
        f"/device/{PILOT}/happ?platform=windows", headers={"User-Agent": agent, **extra_headers},
    )
    doc = DashboardHTML(page.get_data(as_text=True))
    downloads, = [n for n in doc.nodes if "data-platform-downloads" in n["attrs"]]
    links = [n for n in doc.within(downloads) if "data-happ-installer" in n["attrs"]]
    assert [n["attrs"]["data-happ-installer"] for n in links] == ["x64", "arm64"]
    visible = [n["attrs"]["data-happ-installer"] for n in links if "hidden" not in n["attrs"]]
    expected = [] if recommended == "unsupported" else [recommended] if recommended else ["x64", "arm64"]
    assert visible == expected
    windows, = [n for n in doc.within(downloads) if n in doc.with_class("windows-downloads")]
    assert ("data-happ-arch-auto" in windows["attrs"]) is (recommended is None)
    message, = [n for n in doc.within(windows) if "data-windows-unsupported" in n["attrs"]]
    if recommended:
        assert ("hidden" not in message["attrs"]) is (recommended == "unsupported")


@pytest.mark.usefixtures("device_runtime")
def test_unidentified_system_can_choose_an_installer():
    path = f"/device/{PILOT}/happ"
    for suffix, selected in [("", ""), ("?platform=android", "android")]:
        page = DashboardHTML(device_browser().get(path + suffix, headers={"User-Agent": "example"}).get_data(as_text=True))
        form, = page.with_class("installer-system")
        assert form["attrs"]["method"] == "get" and form["attrs"]["action"] == path
        options = [n["attrs"] for n in page.within(form) if n["tag"] == "option"]
        assert [o["value"] for o in options if "selected" in o] == [selected]
        assert {o["value"] for o in options} == {"", "ios", "android", "windows", "macos", "linux"}
        assert {n["attrs"]["data-installer-for"] for n in page.nodes if n["tag"] == "template"} == {
            "ios", "android", "windows", "macos", "linux",
        }


def test_saved_guide_links_respect_access_and_redirect_to_creation_or_device(runtime):  # noqa: F811
    client = browser()
    assert browser(None).get("/help/install").location == "/login"
    assert client.get("/help/install?client_app=happ").status_code == 403
    assert client.get("/help/install").location == "/dashboard"
    assert client.get("/help/install?client_app=wireguard&setup=1").location == "/add?client_app=wireguard"
    response = client.get("/help/install?client_app=wireguard&device=alice-classic&platform=android",
                          headers={"User-Agent": "Windows NT"})
    assert response.status_code == 302 and response.location == "/device/alice-classic?platform=android"
    enable_member(runtime)
    assert client.get("/help/install?client_app=happ&device=alice-happ").location == "/device/alice-happ/happ"
    assert client.get("/help/install?client_app=happ&device=alice-classic").status_code == 404
    assert client.get("/help/install?device=missing").status_code == 404


@pytest.mark.parametrize("headers,expected", [
    ({"User-Agent": "Mozilla/5.0 (Macintosh) Mobile/15E148 Safari/604.1"}, "ios"),
    ({"User-Agent": "Mozilla/5.0", "Sec-CH-UA-Platform": '"Android"'}, "android"),
])
@pytest.mark.usefixtures("device_runtime")
def test_mobile_storefront_with_reduced_agent(headers, expected):
    client = device_browser()
    path = f"/device/{PILOT}/happ"
    for suffix, result in [("", expected), ("?platform=windows", "windows")]:
        page = DashboardHTML(client.get(path + suffix, headers=headers).get_data(as_text=True))
        assert not page.with_class("installer-system")
        downloads, = [n for n in page.nodes if "data-platform-downloads" in n["attrs"]]
        links = [n for n in page.within(downloads) if n in page.with_class("device-app-download")]
        if result == "windows":
            assert links[0]["attrs"]["href"].endswith("/setup-Happ.x64.exe")
        elif result == "ios":
            assert links[0]["attrs"]["href"] == "https://apps.apple.com/app/id6504287215"
        else:
            assert links[0]["attrs"]["href"].endswith("/Happ.apk")


def test_windows_release_refresh_validates_assets_and_falls_back(runtime, monkeypatch):  # noqa: F811
    import io
    import json
    from unittest.mock import Mock

    from wg_panel import happ_downloads

    now = [100.]
    monkeypatch.setattr(happ_downloads, "monotonic", lambda: now[0])
    monkeypatch.setattr(happ_downloads, "_expires", 0.)
    monkeypatch.setattr(happ_downloads, "_release", {})
    def payload(tag):
        asset = "setup-Happ.x64.exe"
        return io.BytesIO(json.dumps({"draft": False, "prerelease": False, "tag_name": tag,
            "assets": [{"name": asset, "state": "uploaded",
                        "browser_download_url": happ_downloads.RELEASES + f"download/{tag}/{asset}"},
                       {"name": "setup-Happ.arm64.exe", "state": "uploaded",
                        "browser_download_url": "https://example.org/file.exe"}]}).encode())
    fetch = Mock(side_effect=[payload("1.0"), payload("1.1"), OSError("offline")])
    monkeypatch.setattr(happ_downloads, "urlopen", fetch)
    client = browser()
    path = "/help/install/happ-release.json"
    assert client.get(path).status_code == 403 and fetch.call_count == 0
    enable_member(runtime)
    for tag in ("1.0", "1.1"):
        data = client.get(path).get_json()
        assert data == {"tag": tag, "links": {"x64": happ_downloads.RELEASES + f"download/{tag}/setup-Happ.x64.exe"}}
        assert client.get(path).get_json() == data
        now[0] += 301
    assert client.get(path).get_json() == {}
    assert fetch.call_count == 3


def test_happ_installer_resolves_architecture_and_release_without_late_visible_changes():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required to exercise the browser scripts")
    runner = Path(__file__).with_name("happ_installer_runtime.cjs")
    result = subprocess.run([node, str(runner)], check=False, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
