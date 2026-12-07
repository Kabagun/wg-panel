"""DNS routing and address-family rollout for ordinary Happ profiles."""

import re
from ipaddress import ip_interface
from pathlib import Path

from . import core
from .happ_dns import resolver_ip

ACCOUNT_MARKER = "happ_split_dns_account"
IPV4_ACCOUNT_MARKER = "happ_ipv4_account"
PARALLEL_ACCOUNT_MARKER = "happ_parallel_dns_account"


def enabled_for(device, marker_name=ACCOUNT_MARKER):
    """The parallel DNS pilot only accepts a single immutable account ID."""
    if device["safe_internet"]:
        return False
    try:
        with (Path(core.DATA_DIR) / marker_name).open("rb") as marker:
            target = re.fullmatch(rb"(all|[0-9a-f]{64})(?:\r?\n)?", marker.read(67))
    except OSError:
        return False
    if target is None:
        return False
    if target[1] == b"all":
        return marker_name in (ACCOUNT_MARKER, IPV4_ACCOUNT_MARKER)
    owner = core.load_users().get(device["owner"], {})
    return owner.get("account_id") == target[1].decode("ascii")


def policy_for(device):
    split = enabled_for(device)
    ipv4 = enabled_for(device, IPV4_ACCOUNT_MARKER)
    parallel = split and ipv4 and enabled_for(device, PARALLEL_ACCOUNT_MARKER)
    return split, ipv4, parallel


def configure(profile, upstreams, *, split=True, ipv4_only=False, parallel=False):
    """Filter ordinary DNS at the tunnel while preserving the mode's resolver routes."""
    rules = profile["routing"]["rules"]
    domains = list(dict.fromkeys(
        domain for rule in rules if rule["outboundTag"] == "vpn"
        for domain in rule.get("domain", ())
    )) if split else []
    addresses = [
        resolver_ip(server["address"] if isinstance(server, dict) else server)
        for server in upstreams
    ]
    vpn_dns = "split-dns-vpn"
    default_dns, default_route = ("split-dns-direct", "direct") if split else ("ipv4-dns-vpn", "vpn")
    vpn = next(out for out in profile["outbounds"] if out["tag"] == "vpn")
    tunnel_addresses = vpn["settings"].get("address", ()) if vpn["protocol"] == "wireguard" else ()
    vpn_ipv4_only = ipv4_only or (
        bool(tunnel_addresses) and all(ip_interface(ip).version == 4 for ip in tunnel_addresses)
    )
    vpn_server = {"domains": domains, "skipFallback": True, "tag": vpn_dns}
    if vpn_ipv4_only:
        vpn_server["queryStrategy"] = "UseIPv4"
    servers = [{"address": address, **vpn_server} for address in addresses if domains]
    servers.extend({"address": address, "tag": default_dns} for address in addresses)
    old_dns_tag = profile.get("dns", {}).get("tag")
    profile["dns"] = {
        "servers": servers, "queryStrategy": "UseIPv4" if ipv4_only else "UseIP",
        "disableFallbackIfMatch": True,
    }
    parallel = parallel and split and ipv4_only
    if parallel:
        profile["dns"]["enableParallelQuery"] = True

    query_rules = []
    if ipv4_only:
        # HTTPS/SVCB can carry ipv6hint. ANY can return all three record types.
        query_rules.append({"qType": "28,64,65,255", "action": "return", "rCode": 0})
    if domains:
        address_types = "1" if vpn_ipv4_only else "1,28"
        query_rules.append({"domain": domains, "qType": address_types, "action": "hijack"})
        if not ipv4_only:
            empty_types = "28,64,65" if vpn_ipv4_only else "64,65"
            query_rules.append({"domain": domains, "qType": empty_types, "action": "return", "rCode": 0})
        # Never forward a listed name's auxiliary queries through the direct resolver.
        query_rules.append({"domain": domains, "action": "return", "rCode": 5})
    # Route remaining A queries through the built-in direct resolver group so
    # both servers can answer. Listed names must match the VPN rules first.
    if not split or parallel:
        query_rules.append({"qType": "1", "action": "hijack"})
    query_rules.append({"action": "direct"})
    profile["outbounds"] = [out for out in profile["outbounds"] if out["tag"] != "dns-out"]
    profile["outbounds"].append({
        "tag": "dns-out", "protocol": "dns",
        # A TUN may hand the OS a virtual DNS address with no real upstream there.
        "settings": {"rewriteAddress": addresses[0], "rewritePort": 53, "rules": query_rules},
        "streamSettings": {"sockopt": {"dialerProxy": default_route}},
    })
    dns_routes = []
    if split:
        dns_routes.append({"type": "field", "inboundTag": [vpn_dns], "outboundTag": "vpn"})
    dns_routes.extend([
        {"type": "field", "inboundTag": [default_dns], "outboundTag": default_route},
        {"type": "field", "network": "tcp,udp", "port": "53", "outboundTag": "dns-out"},
    ])
    if ipv4_only:
        # A literal from cache, encrypted DNS, or sniffed traffic can bypass DNS filtering.
        # Keep the DNS interception above this guard for clients using an IPv6 DNS stub.
        dns_routes.append({"type": "field", "ip": ["::/0"], "outboundTag": "block"})
        vpn["targetStrategy"] = "ForceIPv4"
        direct = next(out for out in profile["outbounds"] if out["tag"] == "direct")
        direct["settings"]["domainStrategy"] = "ForceIPv4"
    dns_routes.extend(
        rule for rule in rules if rule.get("inboundTag") != [old_dns_tag]
        and not (rule.get("port") == "53" and rule["outboundTag"] in ("dns-out", "vpn"))
    )
    profile["routing"]["rules"] = dns_routes
