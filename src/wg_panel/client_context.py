import ipaddress
import json
import os
import socket
import threading
import time
import urllib.request

try:
    from user_agents import parse as parse_user_agent
except ImportError:  # pragma: no cover - deployment installs the dependency.
    parse_user_agent = None


GEOIP_CACHE_TTL_SECS = 6 * 60 * 60
GEOIP_URL = "https://ipwho.is/{ip}"
GEOIP_MAX_RESPONSE_BYTES = 64 * 1024

_geoip_cache = {}
_geoip_lock = threading.Lock()
_endpoint_cache = {"time": 0, "ips": []}
_endpoint_lock = threading.Lock()


def get_client_ip(req):
    """Return the client IP normalized by Flask/ProxyFix."""
    return _normalize_ip(req.remote_addr or "") or "unknown"


def get_client_ip_chain(req):
    """Return only the trusted, proxy-normalized address."""
    ip = get_client_ip(req)
    return [] if ip == "unknown" else [ip]


def _normalize_ip(raw_ip):
    try:
        return str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return ""


def _cached_geo(ip):
    with _geoip_lock:
        entry = _geoip_cache.get(ip)
        if entry and time.time() - entry["time"] < GEOIP_CACHE_TTL_SECS:
            return entry["data"]
    return None


def _cached_endpoint():
    with _endpoint_lock:
        if _endpoint_cache["ips"] and time.time() - _endpoint_cache["time"] < GEOIP_CACHE_TTL_SECS:
            return _endpoint_cache["ips"][0]
    return _normalize_ip(os.getenv("WG_PANEL_PUBLIC_IP", ""))


def lookup_ip_geo(ip):
    """Look up public IP metadata. Failures return an empty dict."""
    if not _is_public_ip(ip):
        return {}

    now = time.time()
    cached = _cached_geo(ip)
    if cached is not None:
        return cached

    url = GEOIP_URL.format(ip=ip)
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            content_length = int(response.headers.get("Content-Length", "0") or 0)
            if content_length > GEOIP_MAX_RESPONSE_BYTES:
                return {}
            payload = response.read(GEOIP_MAX_RESPONSE_BYTES + 1)
            if len(payload) > GEOIP_MAX_RESPONSE_BYTES:
                return {}
            raw = json.loads(payload.decode("utf-8"))
    except (OSError, TimeoutError, ValueError, json.JSONDecodeError):
        return {}

    returned_ip = _normalize_ip(str(raw.get("ip") or ""))
    if raw.get("success") is not True or returned_ip != ip:
        data = {}
    else:
        connection = raw.get("connection") if isinstance(raw.get("connection"), dict) else {}
        timezone_data = raw.get("timezone") if isinstance(raw.get("timezone"), dict) else {}
        asn = connection.get("asn")
        data = {
            "status": "success",
            "country": raw.get("country"),
            "countryCode": raw.get("country_code"),
            "regionName": raw.get("region"),
            "city": raw.get("city"),
            "timezone": timezone_data.get("id"),
            "isp": connection.get("isp"),
            "org": connection.get("org"),
            "as": f"AS{asn}" if asn else "",
            "asname": connection.get("domain"),
            "query": returned_ip,
        }

    with _geoip_lock:
        _geoip_cache[ip] = {"time": now, "data": data}
        if len(_geoip_cache) > 512:
            _geoip_cache.pop(next(iter(_geoip_cache)))
    return data


def build_registration_notification(username, reg_time, req, *, cached_only=False):
    """Build the Telegram text for a new VPN registration."""
    client_ip = get_client_ip(req)
    ip_chain = get_client_ip_chain(req)
    lookup = _cached_geo if cached_only else lookup_ip_geo
    geo = lookup(client_ip)
    endpoint_ip = ""
    if not geo:
        endpoint_ip = _cached_endpoint() if cached_only else get_vpn_endpoint_ip()
    endpoint_geo = lookup(endpoint_ip) if endpoint_ip else {}
    ua = summarize_user_agent(req.user_agent.string or "")

    lines = [
        "\U0001f514 *New VPN registration*",
        "",
        f"\U0001f464 Username: `{_tg_code(username)}`",
        f"\U0001f552 Time: `{_tg_code(reg_time)}`",
        f"\U0001f310 IP: `{_tg_code(client_ip)}`",
    ]

    private_ips = [ip for ip in ip_chain if ip != client_ip and not _is_public_ip(ip)]
    if private_ips:
        lines.append(f"\U0001f517 Internal IP: `{_tg_code(', '.join(private_ips), 160)}`")

    if geo:
        lines.extend(
            [
                f"\U0001f4cd Location: `{_tg_code(_join_geo(geo, ['country', 'countryCode', 'regionName', 'city']))}`",
                f"\U0001f3e2 Network: `{_tg_code(_join_geo(geo, ['isp', 'org']))}`",
                f"\U0001f6f0 ASN: `{_tg_code(_join_geo(geo, ['as', 'asname']))}`",
                f"\U0001f9ed Timezone: `{_tg_code(geo.get('timezone') or 'unknown')}`",
                f"\U0001f6e1 Flags: `{_tg_code(_format_flags(geo))}`",
            ]
        )
    else:
        lines.append("📍 Location: `unavailable`" if _is_public_ip(client_ip) else "📍 Location: `private VPN/local IP`")
        if endpoint_ip:
            lines.append(f"\U0001f6dc VPN Endpoint: `{_tg_code(endpoint_ip)}`")
        if endpoint_geo:
            lines.extend(
                [
                    f"\U0001f5fa VPN Location: `{_tg_code(_join_geo(endpoint_geo, ['country', 'countryCode', 'regionName', 'city']))}`",
                    f"\U0001f3e2 VPN Network: `{_tg_code(_join_geo(endpoint_geo, ['isp', 'org']))}`",
                    f"\U0001f6f0 VPN ASN: `{_tg_code(_join_geo(endpoint_geo, ['as', 'asname']))}`",
                ]
            )

    lines.extend(
        [
            f"\U0001f4bb Device: `{_tg_code(ua['device'])}`",
            f"\U0001f310 Browser: `{_tg_code(ua['browser'])}`",
            f"\U0001f9fe UA: `{_tg_code(ua['raw'], 160)}`",
        ]
    )
    return "\n".join(lines)


def get_vpn_endpoint_ip():
    """Return the public VPN endpoint IP from env or WG_PANEL_DOMAIN DNS."""
    now = time.time()
    with _endpoint_lock:
        if _endpoint_cache["ips"] and now - _endpoint_cache["time"] < GEOIP_CACHE_TTL_SECS:
            return _endpoint_cache["ips"][0]

    candidates = []
    explicit_ip = os.getenv("WG_PANEL_PUBLIC_IP", "").strip()
    if explicit_ip:
        candidates.append(explicit_ip)

    domain = os.getenv("WG_PANEL_DOMAIN", "").strip()
    if domain and domain != "localhost":
        try:
            for result in socket.getaddrinfo(domain, None):
                candidates.append(result[4][0])
        except OSError:
            pass

    ips = []
    for candidate in candidates:
        ip = _normalize_ip(candidate)
        if ip and _is_public_ip(ip) and ip not in ips:
            ips.append(ip)

    with _endpoint_lock:
        _endpoint_cache["time"] = now
        _endpoint_cache["ips"] = ips
    return ips[0] if ips else ""


def summarize_user_agent(raw_user_agent):
    raw = _single_line(raw_user_agent, limit=240)
    if parse_user_agent is None or not raw:
        return {"browser": "unknown", "device": "unknown", "raw": raw or "unknown"}

    parsed = parse_user_agent(raw)
    browser = _format_family_version(parsed.browser.family, parsed.browser.version_string)
    os_name = _format_family_version(parsed.os.family, parsed.os.version_string)
    device_bits = []
    if parsed.is_mobile:
        device_bits.append("mobile")
    elif parsed.is_tablet:
        device_bits.append("tablet")
    elif parsed.is_pc:
        device_bits.append("pc")
    elif parsed.is_bot:
        device_bits.append("bot")
    if parsed.device.family and parsed.device.family != "Other":
        device_bits.append(parsed.device.family)
    if os_name != "unknown":
        device_bits.append(os_name)

    return {
        "browser": browser,
        "device": ", ".join(device_bits) or "unknown",
        "raw": raw or "unknown",
    }


def _is_public_ip(ip):
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_reserved
        or parsed.is_unspecified
    )


def _join_geo(data, keys):
    values = []
    for key in keys:
        value = str(data.get(key) or "").strip()
        if value and value not in values:
            values.append(value)
    return ", ".join(values) or "unknown"


def _format_flags(data):
    return ", ".join(
        [
            f"mobile={_yes_no(data.get('mobile'))}",
            f"proxy={_yes_no(data.get('proxy'))}",
            f"hosting={_yes_no(data.get('hosting'))}",
        ]
    )


def _format_family_version(family, version):
    family = (family or "").strip()
    version = (version or "").strip()
    if not family or family == "Other":
        return "unknown"
    return f"{family} {version}".strip()


def _yes_no(value):
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def _tg_code(value, limit=120):
    return _single_line(str(value or "unknown"), limit).replace("`", "'")


def _single_line(value, limit):
    cleaned = " ".join(str(value or "").split())
    return cleaned[:limit] if len(cleaned) > limit else cleaned
