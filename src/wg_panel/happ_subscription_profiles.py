"""Build the three pairs of mainstream Happ profiles from the existing exports."""

import base64
import json
from copy import deepcopy

from . import core, happ_pilot
from .happ_subscription_info import server_profile_label

_MODE_ORDER = ("custom", "by-ru-direct", "all")
_LABELS = {
    "custom": ("🇫🇮 🧠 Умный VPN", "Сайты из списка через VPN"),
    "by-ru-direct": ("🇫🇮 🏡 РБ/РФ напрямую", "Остальной интернет через VPN"),
    "all": ("🇫🇮 🌐 Весь интернет", "Весь интернет через VPN"),
}
_ROUTING_PREFIX = "happ://routing/onadd/"


def _vpn_outbound(profile):
    return next(outbound for outbound in profile["outbounds"] if outbound["tag"] == "vpn")


def _is_reality(profile):
    outbound = _vpn_outbound(profile)
    return (outbound["protocol"] == "vless"
            and outbound.get("streamSettings", {}).get("security") == "reality")


def _use_system_dns(profile):
    # Happ assigns the OS resolver via the shared routing header. Forward its
    # DNS packets through the selected protocol, without Xray DNS interception.
    dns_tag = profile.pop("dns")["tag"]
    profile["routing"]["domainStrategy"] = "AsIs"
    rules = profile["routing"]["rules"]
    rules[:] = [rule for rule in rules if rule.get("inboundTag") != [dns_tag]]
    for rule in rules:
        if rule["outboundTag"] == "dns-out":
            rule["outboundTag"] = "vpn"

    profile["outbounds"][:] = [out for out in profile["outbounds"] if out["tag"] != "dns-out"]
    for outbound in profile["outbounds"]:
        if outbound["tag"] == "direct":
            outbound["streamSettings"]["sockopt"]["domainStrategy"] = "AsIs"
    for inbound in profile["inbounds"]:
        sniffing = inbound.get("sniffing", {})
        if sniffing.get("enabled"):
            sniffing["routeOnly"] = True


def standard_profiles(device, configs, rules):
    """Return pairs for subscriptions backed by a VLESS listener and WG peers."""
    names = {server_profile_label(mode): mode for mode in _MODE_ORDER}
    sources = {
        names[profile["remarks"]]: profile for profile in configs
        if profile["remarks"] in names and _is_reality(profile)
    }
    if len(sources) != len(_MODE_ORDER):
        return None

    profiles = []
    with core._wireguard_lock:
        for mode in _MODE_ORDER:
            vless = deepcopy(sources[mode])
            if not device["safe_internet"]:
                _use_system_dns(vless)
            wireguard = deepcopy(vless)
            wg_config = happ_pilot.exported_config(device, mode, rules, "wireguard")
            wg_outbound = _vpn_outbound(wg_config)
            wireguard["outbounds"] = [
                wg_outbound if outbound["tag"] == "vpn" else outbound
                for outbound in wireguard["outbounds"]
            ]
            label, description = _LABELS[mode]
            vless["remarks"] = label + " · VLESS"
            wireguard["remarks"] = label + " · WireGuard"
            for profile in (vless, wireguard):
                profile.setdefault("meta", {})["serverDescription"] = description
            profiles.extend((vless, wireguard))
    return profiles


def system_dns_routing_header(link):
    routing = json.loads(base64.b64decode(link.removeprefix(_ROUTING_PREFIX), validate=True))
    routing["DomainStrategy"] = "AsIs"
    payload = json.dumps(routing, ensure_ascii=False, separators=(",", ":")).encode()
    return _ROUTING_PREFIX + base64.b64encode(payload).decode("ascii")
