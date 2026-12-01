"""Build the three pairs of mainstream Happ profiles from the existing exports."""

import base64
import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path

from . import core, happ_pilot
from .happ_subscription_info import server_profile_label

_MODE_ORDER = ("custom", "by-ru-direct", "all")
_LABELS = {
    "custom": ("🇫🇮 🧠 Умный VPN", "Сайты из списка через VPN"),
    "by-ru-direct": ("🇫🇮 🏡 РБ/РФ напрямую", "Остальной интернет через VPN"),
    "all": ("🇫🇮 🌐 Весь интернет", "Весь интернет через VPN"),
}
_ROUTING_PREFIX = "happ://routing/onadd/"
DEFAULT_ROUTING_STRATEGY = "IPIfNonMatch"
XRAY_DNS_TRIAL = "happ_xray_dns_trial"


def _vpn_outbound(profile):
    return next(outbound for outbound in profile["outbounds"] if outbound["tag"] == "vpn")


def _is_reality(profile):
    outbound = _vpn_outbound(profile)
    return (outbound["protocol"] == "vless"
            and outbound.get("streamSettings", {}).get("security") == "reality")


def xray_dns_trial_enabled(device):
    """Bind the trial to the current subscription nonce of one device."""
    nonce = device.get("happ_subscription_nonce")
    if device["safe_internet"] or not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        return False
    try:
        with (Path(core.DATA_DIR) / XRAY_DNS_TRIAL).open("rb") as trial:
            target = trial.read(66)
    except OSError:
        return False
    expected = hashlib.sha256(nonce.encode("ascii")).hexdigest().encode("ascii")
    return target in (expected, expected + b"\n")


def _keep_client_resolved_routes(profile):
    # Keep destination selection identical for the system and Xray DNS tests.
    profile["routing"]["domainStrategy"] = "AsIs"
    for outbound in profile["outbounds"]:
        if outbound["tag"] == "direct":
            outbound["streamSettings"]["sockopt"]["domainStrategy"] = "AsIs"
    for inbound in profile["inbounds"]:
        sniffing = inbound.get("sniffing", {})
        if sniffing.get("enabled"):
            sniffing["routeOnly"] = True


def _replace_dns(profile, dns):
    """Remove forced DNS interception while retaining explicit resolver IP rules."""
    dns_tag = profile.pop("dns")["tag"]
    rules = profile["routing"]["rules"]
    rules[:] = [rule for rule in rules if rule.get("inboundTag") != [dns_tag]]
    if dns is None:
        # The system DNS variants forward plain DNS through the chosen tunnel.
        for rule in rules:
            if rule["outboundTag"] == "dns-out":
                rule["outboundTag"] = "vpn"
    else:
        profile["dns"] = dns
        rules[:] = [rule for rule in rules if rule["outboundTag"] != "dns-out"]
    profile["outbounds"][:] = [out for out in profile["outbounds"] if out["tag"] != "dns-out"]


def _apply_default_network_settings(profile):
    _replace_dns(profile, {"servers": ["8.8.8.8", "1.1.1.1"], "queryStrategy": "UseIP"})
    routing = profile["routing"]
    routing["domainStrategy"] = DEFAULT_ROUTING_STRATEGY
    rules = routing["rules"]
    catch_all = rules.pop()
    if (set(catch_all) != {"type", "network", "outboundTag"}
            or catch_all["network"] != "tcp,udp"):
        raise ValueError("Invalid default Happ routing rule")
    # A catch-all rule prevents IPIfNonMatch from reaching the IP matching pass.
    # Xray's first outbound supplies the same fallback without that catch-all.
    outbounds = profile["outbounds"]
    outbounds.sort(key=lambda outbound: outbound["tag"] != catch_all["outboundTag"])
    direct = next(outbound for outbound in outbounds if outbound["tag"] == "direct")
    direct["settings"]["domainStrategy"] = "UseIPv4"
    direct["streamSettings"]["sockopt"].pop("domainStrategy")
    rules.insert(0, {"type": "field", "protocol": ["quic"], "outboundTag": "block"})


def standard_profiles(device, configs, rules, *, xray_dns_trial=False):
    """Return pairs for subscriptions backed by a VLESS listener and WG peers."""
    names = {server_profile_label(mode): mode for mode in _MODE_ORDER}
    sources = {
        names[profile["remarks"]]: profile for profile in configs
        if profile["remarks"] in names and _is_reality(profile)
    }
    if len(sources) != len(_MODE_ORDER):
        return None

    trial_profile = None
    profiles = []
    with core._wireguard_lock:
        for mode in _MODE_ORDER:
            vless = deepcopy(sources[mode])
            if not device["safe_internet"]:
                _keep_client_resolved_routes(vless)
                if xray_dns_trial:
                    if mode == "custom":
                        trial_profile = deepcopy(vless)
                        trial_profile["remarks"] = "🧪 Умный VPN · DNS Xray"
                        trial_profile.setdefault("meta", {})["serverDescription"] = "Тест встроенного DNS"
                    _replace_dns(vless, None)
                else:
                    _apply_default_network_settings(vless)
            wireguard = deepcopy(vless)
            wg_config = happ_pilot.exported_config(device, mode, rules, "wireguard")
            wg_outbound = _vpn_outbound(wg_config)
            wireguard["outbounds"] = [
                wg_outbound if outbound["tag"] == "vpn" else outbound
                for outbound in wireguard["outbounds"]
            ]
            label, description = _LABELS[mode]
            vless["remarks"] = label
            wireguard["remarks"] = label + " · ПК при раздаче"
            for profile in (vless, wireguard):
                profile.setdefault("meta", {})["serverDescription"] = description
            profiles.extend((vless, wireguard))
    if trial_profile is not None:
        profiles.append(trial_profile)
    return profiles


def default_routing_header(link):
    routing = json.loads(base64.b64decode(link.removeprefix(_ROUTING_PREFIX), validate=True))
    routing["DomainStrategy"] = DEFAULT_ROUTING_STRATEGY
    payload = json.dumps(routing, ensure_ascii=False, separators=(",", ":")).encode()
    return _ROUTING_PREFIX + base64.b64encode(payload).decode("ascii")
