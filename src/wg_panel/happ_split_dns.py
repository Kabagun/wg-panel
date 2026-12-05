"""Account-scoped split DNS for existing Happ Smart VPN profiles."""

import re
from ipaddress import ip_interface
from pathlib import Path

from . import core
from .happ_dns import resolver_ip

ACCOUNT_MARKER = "happ_split_dns_account"


def enabled_for(device):
    """Bind the pilot to the immutable account, including its existing devices."""
    if device["safe_internet"]:
        return False
    try:
        with (Path(core.DATA_DIR) / ACCOUNT_MARKER).open("rb") as marker:
            target = re.fullmatch(rb"([0-9a-f]{64})(?:\r?\n)?", marker.read(67))
    except OSError:
        return False
    if target is None:
        return False
    owner = core.load_users().get(device["owner"], {})
    return owner.get("account_id") == target[1].decode("ascii")


def configure(profile, upstreams):
    """Apply split DNS using the same domain rules as this Smart profile."""
    rules = profile["routing"]["rules"]
    domains = list(dict.fromkeys(
        domain for rule in rules if rule["outboundTag"] == "vpn"
        for domain in rule.get("domain", ())
    ))
    addresses = [
        resolver_ip(server["address"] if isinstance(server, dict) else server)
        for server in upstreams
    ]
    vpn_dns, direct_dns = "split-dns-vpn", "split-dns-direct"
    vpn = next(out for out in profile["outbounds"] if out["tag"] == "vpn")
    tunnel_addresses = vpn["settings"].get("address", ()) if vpn["protocol"] == "wireguard" else ()
    ipv4_only = bool(tunnel_addresses) and all(ip_interface(ip).version == 4 for ip in tunnel_addresses)
    vpn_server = {"domains": domains, "skipFallback": True, "tag": vpn_dns}
    if ipv4_only:
        # A WireGuard interface without an IPv6 source cannot dial a literal AAAA result.
        vpn_server["queryStrategy"] = "UseIPv4"
    servers = [{"address": address, **vpn_server} for address in addresses if domains]
    servers.extend({"address": address, "tag": direct_dns} for address in addresses)
    old_dns_tag = profile.get("dns", {}).get("tag")
    profile["dns"] = {
        "servers": servers, "queryStrategy": "UseIP", "disableFallbackIfMatch": True,
    }

    # Xray can resolve A/AAAA by QNAME. Forward ordinary DNS packets unchanged,
    # including HTTPS/TXT. Never send auxiliary queries for listed names outside the VPN.
    query_rules = []
    if domains:
        address_types = "1" if ipv4_only else "1,28"
        empty_types = "28,64,65" if ipv4_only else "64,65"
        query_rules = [
            {"domain": domains, "qType": address_types, "action": "hijack"},
            {"domain": domains, "qType": empty_types, "action": "return", "rCode": 0},
            {"domain": domains, "action": "return", "rCode": 5},
        ]
    query_rules.append({"action": "direct"})
    profile["outbounds"] = [out for out in profile["outbounds"] if out["tag"] != "dns-out"]
    profile["outbounds"].append({
        "tag": "dns-out", "protocol": "dns",
        # A TUN may hand the OS a virtual DNS address with no real upstream there.
        "settings": {"rewriteAddress": addresses[0], "rewritePort": 53, "rules": query_rules},
        "streamSettings": {"sockopt": {"dialerProxy": "direct"}},
    })
    profile["routing"]["rules"] = [
        {"type": "field", "inboundTag": [vpn_dns], "outboundTag": "vpn"},
        {"type": "field", "inboundTag": [direct_dns], "outboundTag": "direct"},
        {"type": "field", "network": "tcp,udp", "port": "53", "outboundTag": "dns-out"},
        *[rule for rule in rules if rule.get("inboundTag") != [old_dns_tag]
          and not (rule.get("port") == "53" and rule["outboundTag"] in ("dns-out", "vpn"))],
    ]
    if profile["routing"]["domainStrategy"] == "IPIfNonMatch":
        # A TUN socket already has a destination. Finish its first routing pass
        # before another DNS answer can change the route. A hostname-only request
        # still reaches IPIfNonMatch's DNS pass and can match an earlier IP rule.
        profile["routing"]["rules"].append({
            "type": "field", "ip": ["0.0.0.0/0", "::/0"], "outboundTag": "direct",
        })
