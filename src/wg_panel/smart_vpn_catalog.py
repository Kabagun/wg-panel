"""Categories and search for the active Smart VPN rules."""

import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

from .happ_shared_rules import normalize_domain
from .i18n import t

SEARCH_LIMIT = 300

_CATEGORY_DOMAINS = {
    "ai": (
        "ai.com", "aistudio.google.com", "anthropic.com", "api.individual.githubcopilot.com",
        "chat.com", "chatgpt.com", "claude.ai", "copilot-proxy.githubusercontent.com",
        "copilot.github.com", "copilot.microsoft.com", "cursor-cdn.com", "cursor.com",
        "cursor.sh", "cursorapi.com", "deepmind.google", "gemini.google.com",
        "generativelanguage.googleapis.com", "githubcopilot.com", "grok.com", "groq.com",
        "huggingface.co", "mistral.ai", "oaistatic.com", "oaistatsig.com", "oaiusercontent.com",
        "openai.com", "perplexity.ai", "x.ai",
    ),
    "music": ("spotify.com", "scdn.co", "spotifycdn.com", "spotify.link"),
    "social": (
        "discord.com", "instagram.com", "pscp.tv", "t.co", "t.me", "telegram.org",
        "telegra.ph", "tiktok.com", "twimg.com", "twitter.com", "x.com", "youtube.com",
        "googlevideo.com", "youtu.be", "youtube-nocookie.com", "ytimg.com",
    ),
    "news": (
        "bbc.co.uk", "bbc.com", "bbci.co.uk", "bellingcat.com", "currenttime.tv", "euronews.com",
        "euroradio.fm", "foxnews.com", "telegraf.by", "telegraf.news", "telegraph.co.uk",
        "thebarentsobserver.com", "zerkalo.io",
    ),
    "software": (
        "github.com", "intel.com", "intellij.net", "jb.gg", "jetbrains.com",
        "jetbrains.com.cn", "jetbrains.dev", "jetbrains.net", "jetbrains.org", "jetbrains.ru",
        "jetbrains.space", "kotl.in", "kotlinconf.com", "kotlinlang.org", "microsoft.com",
        "swagger.io", "todesktop.com",
    ),
    "network": (
        "featuregates.org", "hetzner.com", "measurementlab.net", "myip.ru", "myip2.ru",
        "sentry.io", "statsigapi.net",
    ),
    "payments": ("buymeacoffee.com", "coingate.com", "patreon.com", "roboforex.com", "roboforex.org"),
}

OTHER = "other"
CATEGORIES = (*_CATEGORY_DOMAINS, OTHER)
_DOMAIN_CATEGORIES = {
    domain: category for category, domains in _CATEGORY_DOMAINS.items() for domain in domains
}

@dataclass(frozen=True)
class _Service:
    title: str
    domains: tuple[str, ...]
    mark: str
    aliases: tuple[str, ...] = ()


# The map labels active rules. It never adds service or infrastructure domains to the VPN list.
_SERVICES = (
    _Service("ChatGPT", ("chat.com", "chatgpt.com", "oaistatic.com", "oaistatsig.com",
                         "oaiusercontent.com", "openai.com"), "chatgpt", ("OpenAI", "Chat GPT")),
    _Service("Claude", ("anthropic.com", "claude.ai"), "claude", ("Anthropic",)),
    _Service("Spotify", _CATEGORY_DOMAINS["music"], "spotify", ("Спотифай",)),
    _Service("GitHub Copilot", ("copilot-proxy.githubusercontent.com", "copilot.github.com",
                               "copilot.microsoft.com", "githubcopilot.com"), "github-copilot", ("Copilot",)),
    _Service("Gemini", ("aistudio.google.com", "deepmind.google", "gemini.google.com",
                        "generativelanguage.googleapis.com"), "gemini", ("Google Gemini", "Google AI Studio")),
    _Service("Grok", ("grok.com", "x.ai"), "grok", ("xAI",)),
    _Service("X", ("pscp.tv", "t.co", "twimg.com", "twitter.com", "x.com"), "x", ("Twitter", "Твиттер")),
    _Service("Telegram", ("t.me", "telegram.org", "telegra.ph"), "telegram", ("Telegraph", "Телеграм")),
    _Service("YouTube", ("googlevideo.com", "youtu.be", "youtube.com", "youtube-nocookie.com",
                         "ytimg.com"), "youtube", ("Ютуб",)),
    _Service("JetBrains", ("intellij.net", "jb.gg", "jetbrains.com", "jetbrains.com.cn",
                           "jetbrains.dev", "jetbrains.net", "jetbrains.org", "jetbrains.ru",
                           "jetbrains.space"), "jetbrains", ("IntelliJ",)),
    _Service("GitHub", ("github.com",), "github"),
    _Service("BBC", ("bbc.co.uk", "bbc.com", "bbci.co.uk"), "bbc"),
    _Service("Cursor", ("cursor-cdn.com", "cursor.com", "cursor.sh", "cursorapi.com"), "cursor"),
    _Service("Perplexity", ("perplexity.ai",), "perplexity"),
    _Service("Discord", ("discord.com",), "discord"),
    _Service("Instagram", ("instagram.com",), "instagram", ("Инстаграм",)),
    _Service("TikTok", ("tiktok.com",), "tiktok", ("ТикТок",)),
)
_DOMAIN_SERVICES = {
    domain: service for service in _SERVICES for domain in service.domains
}


def _suffix_value(domain, values):
    while domain:
        if value := values.get(domain):
            return value
        _, _, domain = domain.partition(".")
    return None


def preview_services(rules):
    """Examples in the route diagram must be covered by the active list."""
    sites = (("claude", "Claude", "claude.ai"), ("chatgpt", "ChatGPT", "chatgpt.com"),
             ("spotify", "Spotify", "open.spotify.com"))
    active = {rule.removeprefix("domain:"): True for rule in rules}
    return [(slug, label) for slug, label, host in sites if _suffix_value(host, active)]


def default_category(domain):
    """Resolve a known site and its subdomains using the most specific match."""
    return _suffix_value(domain, _DOMAIN_CATEGORIES) or OTHER


def group_domains(rules, categories):
    """List only active domains, using approved categories when available."""
    grouped = {category: [] for category in CATEGORIES}
    for rule in sorted(rules):
        domain = rule.removeprefix("domain:")
        category = categories.get(domain)
        if category not in grouped:
            category = default_category(domain)
        grouped[category].append(domain)
    return {category: domains for category, domains in grouped.items() if domains}


def group_services(groups):
    """Combine the matching active rules into service rows and remaining category rows."""
    rows = {}
    for category, domains in groups.items():
        for domain in domains:
            service = _suffix_value(domain, _DOMAIN_SERVICES)
            row = rows.setdefault(service or category, {
                "title": service.title if service else None,
                "mark": service.mark if service else None,
                "categories": [],
                "domains": [],
            })
            if category not in row["categories"]:
                row["categories"].append(category)
            row["domains"].append(domain)
    return list(rows.values())


def _fold(value):
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def _query_host(query):
    """Return None for a text query and an empty string for invalid host syntax."""
    query = query.replace("\u3002", ".")
    if " " in query or not ("." in query or "://" in query or query.startswith("//")):
        return None
    try:
        url = query if "://" in query or query.startswith("//") else "//" + query
        parsed = urlsplit(url)
        if parsed.hostname and parsed.username is None:
            return normalize_domain(parsed.hostname)
    except ValueError:
        pass
    return ""


def _service_names(service):
    return (service.title, *service.aliases) if service else ()


def _matches_site(domain, service, category_labels, terms):
    decoded = domain
    if "xn--" in domain:
        try:
            decoded = domain.encode("ascii").decode("idna")
        except UnicodeError:
            # Fall back to the stored form for malformed or legacy IDNA labels.
            pass
    searchable = _fold(" ".join((domain, decoded, *_service_names(service), *category_labels)))
    return all(term in searchable for term in terms)


def search_domains(groups, query):
    """Match service names, domain input and either translation of the category."""
    if not query:
        return groups
    value = _fold(query)
    host = _query_host(value)
    if host is not None:
        return {
            category: matches for category, domains in groups.items()
            if (matches := [domain for domain in domains if host == domain or host.endswith("." + domain)])
        }
    terms = value.split()
    category_names = {
        category: tuple(t("smart_category_" + category, language) for language in ("en", "ru"))
        for category in CATEGORIES
    }
    categories = {
        category for category, names in category_names.items() if value in map(_fold, names)
    }
    services = {service for service in _SERVICES if value in map(_fold, _service_names(service))}
    results = {}
    for category, domains in groups.items():
        if categories or services:
            visible = [domain for domain in domains
                       if category in categories or _suffix_value(domain, _DOMAIN_SERVICES) in services]
        else:
            visible = [domain for domain in domains if _matches_site(
                domain, _suffix_value(domain, _DOMAIN_SERVICES), category_names[category], terms,
            )]
        if visible:
            results[category] = visible
    return results
