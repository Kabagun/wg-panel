"""DNS routing and address-family rollout for ordinary Happ profiles."""

import base64
import hashlib
import json
import re
from ipaddress import IPv4Address, IPv4Network, ip_interface
from pathlib import Path
from time import time

from . import core
from .happ_config import normalize_proxy_rules
from .happ_dns import resolver_ip

ACCOUNT_MARKER = "happ_split_dns_account"
IPV4_ACCOUNT_MARKER = "happ_ipv4_account"
MOBILE_NETWORK_MARKER = "happ_mobile_network"
PARALLEL_ACCOUNT_MARKER = "happ_parallel_dns_account"
RECOVERY_ACCOUNT_MARKER = "happ_recovery_dns_account"
DOH_ACCOUNT_MARKER = "happ_doh_account"
XRAY_DOH_DEVICES = "happ_xray_doh_devices"
_DOH_HOSTS = {"1.1.1.1": "cloudflare-dns.com", "8.8.8.8": "dns.google"}
_ROUTING_PREFIX = "happ://routing/onadd/"
SYSTEM_DNS_DEVICES = "happ_system_dns_devices"
SYSTEM_DNS_TRIAL = "happ_system_dns_trial"
WINDOWS_TUN_TRIAL = "happ_windows_tun_trial"
WINDOWS_SYSTEM_DNS_DEVICES = "happ_windows_system_dns_devices"
WINDOWS_SPLIT_DNS_DIR = "happ_windows_split_dns"
_PRIVATE_NETWORKS = tuple(IPv4Network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
TRIAL_SECONDS = 300
SMART_PRIMARY_TIMEOUT_MS = 1000
TCP_RETRY_TIMEOUT_MS = 3500
RECOVERY_BACKUP_TIMEOUT_MS = 3000


def enabled_for(device, marker_name=ACCOUNT_MARKER):
    """Experimental policies only accept one immutable account ID."""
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
        return marker_name in (ACCOUNT_MARKER, IPV4_ACCOUNT_MARKER, MOBILE_NETWORK_MARKER)
    owner = core.load_users().get(device["owner"], {})
    return owner.get("account_id") == target[1].decode("ascii")


def policy_for(device):
    split = enabled_for(device)
    ipv4 = enabled_for(device, IPV4_ACCOUNT_MARKER)
    recovery = split and ipv4 and enabled_for(device, RECOVERY_ACCOUNT_MARKER)
    parallel = split and ipv4 and not recovery and enabled_for(device, PARALLEL_ACCOUNT_MARKER)
    return split, ipv4, parallel, recovery


def apply_doh_trial(device, config, routing, *, mobile=False):
    """Upgrade tagged Xray resolvers. Mobile keeps the tunnel's port 53 path."""
    if not routing.startswith(_ROUTING_PREFIX) or not (mobile or enabled_for(device, DOH_ACCOUNT_MARKER)):
        return routing
    header = json.loads(base64.b64decode(routing.removeprefix(_ROUTING_PREFIX), validate=True))
    for prefix in ("Remote", "Domestic"):
        host = _DOH_HOSTS.get(header.get(prefix + "DNSIP"))
        if not host:
            return routing
        header[prefix + "DNSType"] = "DoH"
        header[prefix + "DNSDomain"] = f"https://{host}/dns-query"

    pending = []
    for profile in config if isinstance(config, list) else [config]:
        dns = profile.get("dns", {})
        servers = []
        seen = set()
        for server in dns.get("servers", []):
            if server == "localhost":
                # Preserve the explicit system resolver for local/corporate names.
                servers.append(server)
                continue
            if not isinstance(server, dict) or server.get("tag") not in (
                "split-dns-direct", "split-dns-vpn", "ipv4-dns-vpn",
            ):
                return routing
            address = server["address"].removeprefix("tcp://")
            if address not in _DOH_HOSTS:
                return routing
            # A TCP fallback for the same provider would duplicate its HTTPS endpoint.
            key = server["tag"], address
            if key not in seen:
                seen.add(key)
                # Use IP certificates for Xray bootstrap, retaining the outbound tag.
                servers.append({**server, "address": f"https://{address}/dns-query"})
        if not seen:
            return routing
        pending.append((dns, servers))
    for dns, servers in pending:
        dns["servers"] = servers
    # Keep the original DoU header so the tunnel sends ordinary queries to
    # dns-out on port 53. Native DoH would reach port 443 already encrypted.
    if mobile or _device_list_contains(XRAY_DOH_DEVICES, _subscription_digest(device)):
        return routing
    payload = json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode()
    return _ROUTING_PREFIX + base64.b64encode(payload).decode("ascii")


def _subscription_digest(device):
    nonce = device.get("happ_subscription_nonce")
    if device["safe_internet"] or not isinstance(nonce, str) or not re.fullmatch("[a-f0-9]{64}", nonce):
        return None
    return hashlib.sha256(nonce.encode("ascii")).hexdigest().encode("ascii")


def _device_list_contains(marker_name, digest):
    if digest is None:
        return False
    try:
        with (Path(core.DATA_DIR) / marker_name).open("rb") as marker:
            entries = marker.read(4097)
    except OSError:
        return False
    valid = len(entries) <= 4096 and re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n[0-9a-f]{64})*\r?\n?", entries)
    return bool(valid and digest in entries.splitlines())


def system_dns_for(device):
    """Allow individual pilot subscriptions to opt in or roll back."""
    digest = _subscription_digest(device)
    if digest is None:
        return False
    return _device_list_contains(SYSTEM_DNS_DEVICES, digest) or system_dns_trial_for(device)


def system_dns_trial_for(device):
    """Require a current subscription and a bounded, unexpired server-side trial."""
    try:
        with (Path(core.DATA_DIR) / SYSTEM_DNS_TRIAL).open("rb") as marker:
            match = re.fullmatch(rb"([0-9a-f]{64}) ([0-9]{10})\n?", marker.read(77))
    except OSError:
        return False
    if match is None or not 0 < int(match[2]) - time() <= TRIAL_SECONDS:
        return False
    return match[1] == _subscription_digest(device)


def windows_tun_trial_for(device):
    digest = _subscription_digest(device)
    if digest is None:
        return False
    try:
        with (Path(core.DATA_DIR) / WINDOWS_TUN_TRIAL).open("rb") as marker:
            return marker.read(66).removesuffix(b"\n") == digest
    except OSError:
        return False


def windows_system_dns_for(device):
    return _device_list_contains(WINDOWS_SYSTEM_DNS_DEVICES, _subscription_digest(device))


def windows_split_dns_for(device):
    """Optional DNS policy for an opted-in Windows bundle, scoped to its current nonce."""
    digest = _subscription_digest(device)
    if digest is None:
        return None
    path = Path(core.DATA_DIR) / WINDOWS_SPLIT_DNS_DIR / (digest.decode("ascii") + ".json")
    try:
        with path.open("rb") as source:
            data = source.read(4097)
        if len(data) > 4096:
            raise ValueError
        policy = json.loads(data)
        if policy == {"mode": "resolve-listed"}:
            return policy
        if not isinstance(policy, dict) or set(policy) != {"suffixes", "servers"}:
            raise ValueError
        zones, servers = policy["suffixes"], policy["servers"]
        if not isinstance(zones, list) or not zones or not all(isinstance(z, str) and "." in z for z in zones):
            raise ValueError
        if normalize_proxy_rules("\n".join(zones)) != ["domain:" + zone for zone in zones]:
            raise ValueError
        if not isinstance(servers, list) or not 1 <= len(servers) <= 3:
            raise ValueError
        for server in servers:
            if not isinstance(server, str) or not any(IPv4Address(server) in net for net in _PRIVATE_NETWORKS):
                raise ValueError
        if len(set(servers)) != len(servers):
            raise ValueError
        return policy
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        # A bad update must not silently revert this subscription to parallel Windows DNS.
        raise ValueError("Invalid Windows split DNS policy") from None


def _resolver_group(addresses, *, fast_retry, tcp_retry, recovery, **options):
    servers = [{"address": address, **options} for address in addresses]
    if fast_retry:
        servers[0]["timeoutMs"] = SMART_PRIMARY_TIMEOUT_MS
    if tcp_retry:
        # A cached UDP flow can outlive its network. tcp:// opens a fresh
        # routed connection. tcp+local:// would bypass the outbound tag.
        if recovery:
            servers[1]["timeoutMs"] = RECOVERY_BACKUP_TIMEOUT_MS
            servers.append({"address": "tcp://" + addresses[0], **options})
        else:
            servers.insert(1, {"address": "tcp://" + addresses[1],
                               "timeoutMs": TCP_RETRY_TIMEOUT_MS, **options})
    return servers


def configure(profile, upstreams, *, split=True, ipv4_only=False, parallel=False, system_dns=False,
              recovery=False):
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
    recovery = recovery and split and ipv4_only
    parallel = parallel and split and ipv4_only and not recovery
    fast_retry = split and ipv4_only and not parallel and len(set(addresses)) > 1
    tcp_retry = (ipv4_only and not parallel and len(addresses) == len(set(addresses)) == 2
                 and all(ip_interface(address).version == 4 for address in addresses))
    retry = {"fast_retry": fast_retry, "tcp_retry": tcp_retry, "recovery": recovery}
    servers = _resolver_group(addresses, **retry, **vpn_server) if domains else []
    local = system_dns and (parallel or recovery)
    if local:
        servers.append("localhost")
    else:
        servers.extend(_resolver_group(addresses, **retry, tag=default_dns))
    old_dns_tag = profile.get("dns", {}).get("tag")
    profile["dns"] = {
        "servers": servers, "queryStrategy": "UseIPv4" if ipv4_only else "UseIP",
        "disableFallbackIfMatch": True,
    }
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
    # Listed names must match the VPN rules before the default A resolver.
    # A raw forward uses only rewriteAddress and cannot retry the next resolver.
    if not split or parallel or fast_retry or local:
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
