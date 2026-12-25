"""Build standard Happ profiles and a device-scoped Smart VPN comparison."""

import base64
import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path

from . import core, happ_pilot, happ_split_dns
from .happ_config import MODES
from .happ_subscription_info import server_profile_label

_MODE_BY_LABEL = {server_profile_label(mode): mode for mode in MODES}
_LABELS = {
    "custom": ("🇫🇮 🧠 Умный VPN", "Сайты из списка через VPN"),
    "all": ("🇫🇮 🌐 Весь интернет", "Весь интернет через VPN"),
}
_ROUTING_PREFIX = "happ://routing/onadd/"
DEFAULT_ROUTING_STRATEGY = "IPIfNonMatch"
XRAY_DNS_TRIAL = "happ_xray_dns_trial"
QUIC_ACCOUNT_MARKER = "happ_quic_account"
WINDOWS_TUN_TRIAL_LABEL = "🇫🇮 🧠 Умный VPN · DNS системы"
PUBLIC_DNS_ROUTES = ["1.1.1.1/32", "8.8.8.8/32"]
_TUN_DNS = "198.18.96.2"
_PRIVATE_DNS_HOST = "internal-servers.invalid"


def _vpn_outbound(profile):
    return next(outbound for outbound in profile["outbounds"] if outbound["tag"] == "vpn")


def _is_reality(profile):
    outbound = _vpn_outbound(profile)
    return (outbound["protocol"] == "vless"
            and outbound.get("streamSettings", {}).get("security") == "reality")


def xray_dns_trial_first_profile(device):
    """Return the first trial profile for the device's current subscription nonce."""
    nonce = device.get("happ_subscription_nonce")
    if device["safe_internet"] or not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        return None
    expected = hashlib.sha256(nonce.encode("ascii")).hexdigest().encode("ascii")
    xray_first = expected + b" dns-xray-first"
    try:
        with (Path(core.DATA_DIR) / XRAY_DNS_TRIAL).open("rb") as trial:
            target = trial.read(len(xray_first) + 2).removesuffix(b"\n")
    except OSError:
        return None
    return {expected: "Системный DNS", xray_first: "DNS Xray"}.get(target)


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


def _use_windows_resolver(profile):
    dns = profile.pop("dns", {})
    dns_tags = {dns.get("tag")}
    # The system resolver has no server tag, but its direct rule is still present.
    if "localhost" in dns.get("servers", ()):
        dns_tags.add("split-dns-direct")
    dns_tags.update(server.get("tag") for server in dns.get("servers", ())
                    if isinstance(server, dict))
    dns_tags.discard(None)
    rules = profile["routing"]["rules"]
    rules[:] = [
        {"type": "field", "ip": list(PUBLIC_DNS_ROUTES), "outboundTag": "vpn"},
        *(rule for rule in rules if rule["outboundTag"] != "dns-out"
          and rule.get("ip") != PUBLIC_DNS_ROUTES
          and not dns_tags.intersection(rule.get("inboundTag", ()))
          and not (rule.get("port") == "53" and "ip" not in rule)),
    ]
    _keep_client_resolved_routes(profile)
    profile["outbounds"][:] = [out for out in profile["outbounds"] if out["tag"] != "dns-out"]
    direct = next(out for out in profile["outbounds"] if out["tag"] == "direct")
    direct["settings"]["domainStrategy"] = "AsIs"


def _vpn_resolvers(profile, *, domains=()):
    # Both Windows policies retry the second resolver inside the same WireGuard peer.
    profile["dns"] = {
        "servers": [{"address": ip.removesuffix("/32"), "timeoutMs": 950} for ip in PUBLIC_DNS_ROUTES],
        "tag": "vpn-resolvers", "disableCache": True, "queryStrategy": "UseIPv4" if domains else "UseIP",
        "enableParallelQuery": False,
    }
    if domains:
        profile["dns"]["disableFallback"] = True
        for server in profile["dns"]["servers"]:
            server.update(domains=domains, skipFallback=True)
    profile["routing"]["rules"].insert(0, {
        "type": "field", "inboundTag": ["vpn-resolvers"], "network": "udp,tcp", "port": "53",
        "ip": list(PUBLIC_DNS_ROUTES), "outboundTag": "vpn",
    })


def _route_listed_dns(profile):
    # sing-box passes only listed A/AAAA requests to this SOCKS destination.
    socks = next(i for i in profile["inbounds"] if i["protocol"] == "socks")
    profile["outbounds"].append({"tag": "listed-dns", "protocol": "dns", "settings": {}})
    profile["routing"]["rules"].insert(0, {
        "type": "field", "inboundTag": [socks["tag"]], "network": "udp,tcp", "port": "53",
        "ip": [_TUN_DNS + "/32"], "outboundTag": "listed-dns",
    })
    _vpn_resolvers(profile)


def _resolve_listed_again(smart, domains):
    if not domains:
        return
    # Windows resolves first. Pass the detected name to the outbound so that
    # WireGuard can look it up again. Direct connections keep the OS resolver.
    _vpn_resolvers(smart, domains=domains)
    _vpn_outbound(smart)["targetStrategy"] = "ForceIPv4"
    for inbound in smart["inbounds"]:
        sniffing = inbound.get("sniffing", {})
        if sniffing.get("enabled"):
            sniffing["routeOnly"] = False


def _apply_windows_dns(tunnel, profiles, policy):
    smart_labels = {_LABELS["custom"][0], server_profile_label("custom")}
    smart = next((p for p in profiles if p.get("remarks") in smart_labels), None)
    if smart is None:
        raise ValueError("Missing Windows Smart profile")
    domains = [name for rule in smart["routing"]["rules"] if rule["outboundTag"] == "vpn"
               for name in rule.get("domain", ()) if name.startswith("domain:")]
    if policy.get("mode") == "resolve-listed":
        _resolve_listed_again(smart, domains)
        return

    # Happ shares one TUN across all modes, including the SOCKS DNS handoff.
    names = [name.removeprefix("domain:") for name in domains]
    tun = tunnel["inbounds"][0]
    # A /30 makes the next address the adapter DNS. Keep the IPv6 route local
    # so strict mode does not disable native IPv6 on unrelated interfaces.
    tun["address"] = ["198.18.96.1/30", "fd8a:99a0:141c:1::1/128"]
    tun["route_address"].append("fd8a:99a0:141c:1::2/128")
    tun["strict_route"] = True
    servers = policy["servers"]
    tunnel["route"]["default_domain_resolver"] = "ordinary"
    tunnel["route"]["rules"][:0] = [
        {"ip_cidr": [_TUN_DNS + "/32"], "port": 53, "action": "hijack-dns"},
        # If the private route disappears, never forward these sockets via Happ.
        {"ip_cidr": [ip + "/32" for ip in servers], "port": 53, "action": "reject"},
    ]
    # Leave private TCP sockets unpinned so Windows selects the more specific VPN
    # route. The hosts entry supplies alternate addresses without a bootstrap query.
    dns = tunnel["dns"] = {
        "servers": [
            {"type": "local", "tag": "ordinary"},
            {"type": "tcp", "tag": "company", "server": _PRIVATE_DNS_HOST,
             "domain_resolver": "company-ips", "connect_timeout": "900ms",
             "inet4_bind_address": "0.0.0.0"},
            {"type": "hosts", "tag": "company-ips", "predefined": {_PRIVATE_DNS_HOST: servers}},
        ],
        "rules": [{"domain_suffix": policy["suffixes"], "action": "route", "server": "company"}],
        "final": "ordinary", "disable_cache": True,
    }
    if not names:
        return
    dns["servers"].extend([
        {"type": "udp", "tag": "smart", "server": PUBLIC_DNS_ROUTES[0].removesuffix("/32"),
         "detour": "happ"},
        {"type": "udp", "tag": "address-query", "server": _TUN_DNS, "detour": "happ"},
    ])
    dns["rules"].extend([
        {"domain_suffix": names, "invert": True, "action": "route", "server": "ordinary"},
        {"query_type": ["A", "AAAA"], "action": "route", "server": "address-query"},
    ])
    dns["final"] = "smart"
    for profile in profiles:
        _route_listed_dns(profile)


def configure_windows_tunnel(device, profiles):
    """Keep the Windows routes and optionally isolate private and Smart DNS queries."""
    if not happ_split_dns.windows_system_dns_for(device):
        return {}
    if not profiles or any(_vpn_outbound(p)["protocol"] != "wireguard" for p in profiles):
        return {}
    socks = next(i for i in profiles[0]["inbounds"] if i["protocol"] == "socks")
    for profile in profiles:
        _use_windows_resolver(profile)

    # A /32 leaves no next address for sing-tun's synthetic DNS server.
    # More specific routes to corporate networks still win over the two /1s.
    tunnel = {
        "inbounds": [{
            "type": "tun", "tag": "windows-tun", "interface_name": "Happ-Windows",
            "address": ["198.18.96.1/32"], "stack": "gvisor", "mtu": 1400,
            "auto_route": True, "strict_route": False,
            "route_address": ["0.0.0.0/1", "128.0.0.0/1"],
        }],
        "outbounds": [
            {"type": "socks", "tag": "happ", "version": "5",
             "server": socks["listen"], "server_port": socks["port"]},
            {"type": "direct", "tag": "bypass"},
        ],
        "route": {
            "auto_detect_interface": True,
            "rules": [
                # Both the WireGuard transport and direct Xray sockets must escape the TUN.
                {"action": "route", "process_name": ["xray.exe"], "outbound": "bypass"},
                {"action": "route", "ip_cidr": PUBLIC_DNS_ROUTES, "outbound": "happ"},
                {"action": "route", "port": 53, "outbound": "bypass"},
            ],
            "final": "happ",
        },
    }
    policy = happ_split_dns.windows_split_dns_for(device)
    if policy:
        _apply_windows_dns(tunnel, profiles, policy)
    return {
        "tun-type": "singbox",
        "socks-auth-mode": "from-json",
        "custom-tunnel-config": json.dumps(tunnel, separators=(",", ":")),
    }


def append_windows_tun_trial(device, profiles):
    if not happ_split_dns.windows_tun_trial_for(device):
        return profiles
    smart_labels = {_LABELS["custom"][0], server_profile_label("custom")}
    source = next((profile for profile in profiles
                   if profile.get("remarks") in smart_labels
                   and _vpn_outbound(profile)["protocol"] == "wireguard"), None)
    if source is None:
        return profiles

    trial = deepcopy(source)
    _use_windows_resolver(trial)
    trial["inbounds"].append({
        "tag": "windows-system-tun",
        "protocol": "tun",
        "settings": {
            "name": "happ-system-dns",
            "gateway": ["198.18.255.13/30"],
            "dns": [],
            "autoSystemRoutingTable": ["0.0.0.0/1", "128.0.0.0/1"],
            "autoSystemWfpBlockLeak": [],
        },
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
    })
    trial["remarks"] = WINDOWS_TUN_TRIAL_LABEL
    trial.setdefault("meta", {})["serverDescription"] = "Тест системного DNS в Windows"
    return [*profiles, trial]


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


def _apply_default_network_settings(profile, *, allow_quic=False):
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
    if not allow_quic:
        _block_quic(profile)


def _block_quic(profile):
    profile["routing"]["rules"].insert(
        0, {"type": "field", "protocol": ["quic"], "outboundTag": "block"},
    )


def _with_wireguard(profile, device, mode, rules):
    wireguard = deepcopy(profile)
    outbound = _vpn_outbound(happ_pilot.exported_config(device, mode, rules, "wireguard"))
    wireguard["outbounds"] = [
        outbound if current["tag"] == "vpn" else current for current in wireguard["outbounds"]
    ]
    return wireguard


def _apply_standard_routes(profile, *, allow_quic):
    _keep_client_resolved_routes(profile)
    _apply_default_network_settings(profile, allow_quic=allow_quic)
    # Finish routing a known destination before IPIfNonMatch looks up its sniffed
    # name again. A hostname-only request can still resolve for country/IP rules.
    profile["routing"]["rules"].append({
        "type": "field",
        "ip": ["0.0.0.0/0", "::/0"],
        "outboundTag": profile["outbounds"][0]["tag"],
    })


def _network_settings(device, mobile):
    if mobile:
        # Smart uses sequential DoH with 1 s / 3 s timeouts, even on a link
        # that selects the system resolver when imported on a computer.
        split_dns = allow_quic = True
        return split_dns, allow_quic, {"ipv4_only": True, "recovery": True}
    split_dns, ipv4_only, parallel, recovery = happ_split_dns.policy_for(device)
    allow_quic = happ_split_dns.enabled_for(device, QUIC_ACCOUNT_MARKER)
    system_dns = (parallel or recovery) and happ_split_dns.system_dns_for(device)
    return split_dns, allow_quic, {
        "ipv4_only": ipv4_only, "parallel": parallel, "system_dns": system_dns, "recovery": recovery,
    }


def configure_fallback_network(device, mode, config, *, mobile=False):
    """Apply active policies to single downloads and ordinary non-REALITY bundles."""
    split_dns, allow_quic, dns_options = _network_settings(device, mobile)
    if not (split_dns or dns_options["ipv4_only"]):
        return False
    profiles = config if mode == "bundle" else [config]
    changed = False
    for profile in profiles:
        profile_mode = _MODE_BY_LABEL.get(profile["remarks"]) if mode == "bundle" else mode
        if profile_mode and (dns_options["ipv4_only"] or (split_dns and profile_mode == "custom")):
            upstreams = profile["dns"]["servers"]
            _apply_standard_routes(profile, allow_quic=allow_quic)
            split = split_dns and profile_mode == "custom"
            happ_split_dns.configure(profile, upstreams if split else profile["dns"]["servers"],
                                     split=split, **dns_options)
            changed = True
    return changed


def _smart_test_profiles(device, source, rules, first_profile, *, split_dns):
    xray = deepcopy(source)
    _keep_client_resolved_routes(xray)
    system = deepcopy(xray)
    _replace_dns(system, None)

    reference = deepcopy(xray)
    _apply_default_network_settings(reference)
    without_quic = deepcopy(system)
    _block_quic(without_quic)
    wireguard = _with_wireguard(system, device, "custom", rules)
    if split_dns:
        happ_split_dns.configure(xray, source["dns"]["servers"])

    label, _ = _LABELS["custom"]
    system_variant = (system, "Системный DNS", "VLESS · DNS через систему")
    xray_variant = (xray, "DNS Xray", "VLESS · встроенный DNS")
    quattro_variant = (reference, "Как в Quattro", "DNS и маршрутизация Quattro")
    no_quic_variant = (without_quic, "Системный DNS · без QUIC", "VLESS · системный DNS")
    wireguard_variant = (wireguard, "WireGuard", "WireGuard · системный DNS")
    if first_profile == "DNS Xray":
        variants = (xray_variant, no_quic_variant, quattro_variant, wireguard_variant)
    else:
        variants = (system_variant, xray_variant, quattro_variant, no_quic_variant, wireguard_variant)
    for profile, name, description in variants:
        profile["remarks"] = label + " · " + name
        profile.setdefault("meta", {})["serverDescription"] = description
    return [profile for profile, _, _ in variants]


def standard_profiles(device, configs, rules, *, dns_trial_first_profile=None, transport=None, mobile=False):
    """Build the standard modes from the VLESS configuration and WireGuard peers."""
    sources = {
        _MODE_BY_LABEL[profile["remarks"]]: profile for profile in configs
        if profile["remarks"] in _MODE_BY_LABEL and _is_reality(profile)
    }
    if len(sources) != len(MODES):
        return None

    profiles = []
    split_dns, allow_quic, dns_options = _network_settings(device, mobile)
    with core._wireguard_lock:
        if dns_trial_first_profile and not device["safe_internet"]:
            return _smart_test_profiles(device, sources["custom"], rules, dns_trial_first_profile,
                                        split_dns=split_dns)
        for mode in MODES:
            vless = deepcopy(sources[mode])
            if not device["safe_internet"]:
                _apply_standard_routes(vless, allow_quic=allow_quic)
            label, description = _LABELS[mode]
            vless["remarks"] = label
            vless.setdefault("meta", {})["serverDescription"] = description
            mode_profiles = []
            if transport != "wireguard":
                mode_profiles.append(vless)
            if transport != "vless-reality":
                wireguard = _with_wireguard(vless, device, mode, rules)
                wireguard["remarks"] = label if transport == "wireguard" else label + " · WireGuard"
                mode_profiles.append(wireguard)
            split = split_dns and mode == "custom"
            if split or dns_options["ipv4_only"]:
                for profile in mode_profiles:
                    upstreams = sources[mode]["dns"]["servers"] if split else profile["dns"]["servers"]
                    happ_split_dns.configure(profile, upstreams, split=split, **dns_options)
            profiles.extend(mode_profiles)
    return profiles


def default_routing_header(link):
    routing = json.loads(base64.b64decode(link.removeprefix(_ROUTING_PREFIX), validate=True))
    routing["DomainStrategy"] = DEFAULT_ROUTING_STRATEGY
    payload = json.dumps(routing, ensure_ascii=False, separators=(",", ":")).encode()
    return _ROUTING_PREFIX + base64.b64encode(payload).decode("ascii")
