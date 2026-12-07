# Happ subscription presentation

The standard subscription is named **🛡️ Kabagun VPN**. Its three entries describe
routing independently of the underlying transport:

| Entry | Caption |
| --- | --- |
| 🌐 Всё через VPN | Весь интернет через VPN |
| 🧠 Умный VPN | AI и сервисы из списка → VPN |
| 🏡 РБ/РФ напрямую | РБ/РФ мимо · остальное VPN |

Exported server names start with `🇫🇮` before the mode emoji, so Happ renders the
Finnish server flag in its native icon position. The flag identifies the current
VPN exit, not the countries bypassed by regional routing. See [Happ's flag and
emoji convention](https://www.happ.su/main/ru/dev-docs/emoji).

The announcement shows unlimited service, explicit family protection on/off,
explanations of all three modes and the calendar month being counted. Smart VPN
sends AI and other services from the administrator's list through the VPN; other
destinations go directly.

Only `profile-web-page-url` is emitted. It opens device details without a sign-in
screen using a purpose-separated HMAC capability derived from the current account,
device and subscription nonce. It does not create or modify an account session.
The page is read-only: it shows the connection QR, import/download actions, mode
explanations and monthly usage. Other devices, account administration and destructive
actions remain behind normal authentication. Rotating the subscription link revokes
the page link as well. Paused, removed or unapproved identities fail closed.

Traffic metadata contains recorded upload and download bytes for the current
calendar month in Europe/Minsk. The next month starts at zero; up to 24 observed
months are retained. A zero quota total means unlimited service. Missing or uncertain
counters are omitted rather than inferred from legacy rx/tx history.

Version 2 adds monthly buckets while preserving cumulative totals and raw Xray
checkpoints. A v1 total can seed its start month only; older v1 trackers begin a new
monthly baseline at migration, with no invented backfill. Deltas at a month boundary
belong to the sample time, with approximately one polling interval of uncertainty.
Direct traffic and transport overhead are outside these Xray payload counters.

Happ receives the title and announcement as UTF-8 Base64 headers. Titles fit its
25-character limit, captions fit 30 characters, and announcements fit 200
characters. No provider-specific advanced banner or client controls are required.

In Happ desktop 4.7.2, rows still show transport details below their names rather
than the exported captions. The shared announcement carries the routing
explanations above the three entries.

Existing installations receive the presentation on their next subscription update,
or through the subscription's refresh button. Credentials, routing rules, DNS
settings and tunnel settings remain identical.

Reference: [Happ application management](https://github.com/HappDev/happ_su/blob/main/dev-docs/app-management.md).

## Network policy for ordinary profiles

The private data files `happ_split_dns_account` and `happ_ipv4_account` independently
accept one immutable account ID or the single line `all`. A missing or invalid
selector disables its policy. The public subscription still requires an entitled
device and its existing token.

With both policies enabled, Smart resolves listed domains through the VPN and
other names directly. The regional and full VPN modes resolve through the VPN.
When an app connects to a known IP, all three modes check explicit routing
rules and then use the mode's default route for that IP. A hostname-only
connection can still use DNS to match a country or network rule.
All three modes use IPv4 for destinations handled by Happ, including cached
literal addresses, and block detected QUIC. The archived family profiles keep
their dedicated resolver. Updated profiles take effect on subscription refresh
and reconnect.

For ordinary Smart profiles with both policies and two distinct resolvers,
Xray handles IPv4 address queries in order within the selected group. A
successful address from the first resolver ends the lookup. If that resolver
fails or has no usable address, Xray can try the next one. The first resolver
gets 1 second and the backup keeps its default timeout. Listed names stay on
the VPN even if both providers fail. Other record types keep their existing
rules. Clients using their own encrypted DNS may bypass these rules.

For the Smart parallel DNS pilot, set the private data file
`happ_parallel_dns_account` to one immutable account ID. The selector rejects
`all` and requires both policies above. The existing Smart profile sends A
queries to the built-in Xray resolver, which queries the servers of the selected
group in parallel. Listed names stay on the VPN, even on failure. Other names
use the direct group. Each provider in the chosen group may see uncached
queries. The regional, full and family profiles do not participate. Remove
the selector and refresh the subscription to revert, then reconnect.

Inside that pilot, list subscriptions in the private data file
`happ_system_dns_devices` to use the system resolver for unlisted Smart A
lookups. Each line holds the lowercase SHA-256 hex digest of one subscription's
ASCII nonce. The file accepts up to 4096 bytes. An invalid list enables no
persistent overrides. Rotating the nonce ends that subscription's opt-in.
Remove a line to roll back one device, then refresh and reconnect it. VPN
names keep the two isolated resolvers. Check the effective system resolver
on each client because it may point back to the tunnel.

For a separate five-minute system resolver trial inside that pilot, the private file
`happ_system_dns_trial` accepts the SHA-256 hex digest of one subscription's
ASCII nonce, a space and a ten-digit Unix expiry in seconds. Only a matching
device with at most 300 seconds remaining gets `localhost` for unlisted Smart
A lookups. The listed VPN resolvers stay isolated. The native resolver can
itself belong to the tunnel. Confirm the actual network path on the client.
Expiry or removal ends the trial on subsequent downloads, leaving any
persistent opt-ins in effect. Cached profiles
still need a subscription refresh and reconnect on the client.
