# Happ subscription presentation

The standard subscription is named **🛡️ Kabagun VPN**. Its two modes describe
routing independently of the underlying transport:

| Entry | Caption |
| --- | --- |
| 🌐 Всё через VPN | Весь интернет через VPN |
| 🧠 Умный VPN | AI и сервисы из списка → VPN |

Windows and macOS clients receive WireGuard. Supported iOS and Android
clients receive VLESS. The custom sing-box tunnel is limited to Windows.
Refresh the existing subscription and reconnect to remove the old regional
entry. Existing WireGuard credentials stay valid.

Exported server names start with `🇫🇮` before the mode emoji, so Happ renders the
Finnish server flag in its native icon position. The flag identifies the current
VPN exit. See [Happ's flag and
emoji convention](https://www.happ.su/main/ru/dev-docs/emoji).

The announcement shows unlimited service, explicit family protection on/off,
explanations of both modes and the calendar month being counted. Smart VPN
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
The subscription and device page combine Xray payload counts with the device's
WireGuard counters. The WireGuard collector records client upload from peer RX
and download from peer TX. It attributes each delta to the Minsk month at poll
time, using the existing per-peer checkpoints for both the parent and its bound
mode peers. The last 24 observed WireGuard months are kept separately from Xray.
The full mode shares its peer with the classic WireGuard profile, so both clients'
use of that peer counts toward the same device. WireGuard includes protocol
overhead. Direct traffic is excluded. The admin panel's older UTC-month totals
mix directions across transports and are never added to subscription counters.

Happ receives the title and announcement as UTF-8 Base64 headers. Titles fit its
25-character limit, captions fit 30 characters, and announcements fit 200
characters. No provider-specific advanced banner or client controls are required.

In Happ desktop 4.7.2, rows still show transport details below their names rather
than the exported captions. The shared announcement carries the routing
explanations above the two entries.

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
other names directly. The full VPN mode resolves through the VPN.
When an app connects to a known IP, both modes check explicit routing
rules and then use the mode's default route for that IP. A hostname-only
connection can still use DNS to match a country or network rule.
Both modes use IPv4 for destinations handled by Happ, including cached
literal addresses. The baseline blocks detected QUIC. The archived family profiles keep
their dedicated resolver. Updated profiles take effect on subscription refresh
and reconnect.

### Mobile subscriptions

The private setting `happ_mobile_network` with the single line `all` selects
the standard mobile policy for Happ iOS and Android clients, including single
downloads. It also accepts one account ID. The same link on a computer keeps
its desktop settings. Family and comparison bundles retain their own policies.

Mobile profiles allow QUIC under the usual routing rules and use IPv4.
The tunnel keeps DoU so Xray can intercept TCP and UDP port 53. Xray resolves
A records over HTTPS. Smart uses the VPN for listed domains and direct for
other names, with one second for the first resolver and three for the second
on each route. Full VPN uses only the VPN route. An app's own encrypted DNS
may bypass interception. Other record types can still use port 53.
The mobile policy takes precedence over account and device DNS settings.
Removing the setting restores the prior policies on refresh and reconnect.

### Baseline and per-account settings

With the IPv4 policy and exactly two distinct IPv4 resolvers, ordinary profiles
resolve A queries within their selected group. A successful first response ends
the lookup. The primary UDP timeout is one second for split Smart DNS and the
core default for the other modes. If the primary fails, Xray opens a fresh
TCP connection to the second resolver on the same route. This avoids reusing
a UDP flow left behind by a network change. The TCP attempt has 3.5 seconds
for the connection and reply. The original UDP backup still runs with its full
timeout if TCP fails. If both the primary and TCP are unreachable, this can
add up to 3.5 seconds before that backup. Plain DNS over TCP does not encrypt
direct lookups. Listed names stay on the VPN even if all attempts fail. Other
record types keep their existing rules. Apps using encrypted DNS can bypass them.

For the separate Smart recovery trial, set the private file
`happ_recovery_dns_account` to a single immutable account ID. The selector
rejects `all` and requires both split DNS and IPv4. It takes precedence over
the parallel pilot. Each two-resolver group first tries UDP for one second,
then the second resolver over UDP for three seconds, then a fresh TCP
connection to the first resolver with the core default timeout. This schedules
a later attempt during a brief network interruption. Remove the selector to
return to the previous policy. Refresh the subscription and reconnect after
either change. These settings cannot restore a disconnected cellular session.

To let QUIC follow the standard domain and IP routing rules for one account,
put its immutable account ID in the private data file `happ_quic_account`.
This omits the protocol-specific block in standard profiles, including single
downloads. It leaves DNS, IPv4 restrictions, transport and protected profiles
unchanged. The selector rejects `all`. Remove the file to restore the block.
Refresh the subscription and reconnect after either change.

For the DoH trial, set the private file `happ_doh_account` to one immutable account
ID. The selector rejects `all`. In standard modes with tagged public DNS, the
native routing header requests DoH with a bootstrap IP. Xray also uses HTTPS
for tagged public lookups, retaining the existing outbound tags, filters and
any explicit system resolver. Duplicate TCP retries collapse to one HTTPS
endpoint per provider and route. Other DNS record types forwarded by the DNS
outbound can still use port 53. Native encrypted DNS may bypass Xray's
per-domain resolver selection and record filtering. Check the effective tunnel
settings and client timings after refresh and reconnect. Remove the selector
and refresh/reconnect to restore the previous policy.

Within the DoH trial, `happ_xray_doh_devices` selects individual subscriptions
that keep the original DoU tunnel header. Use the same nonce digest format
and size limit as `happ_system_dns_devices` below. The setting follows the
subscription across client platforms and applies to all its ordinary modes.
The JSON retains the tagged HTTPS resolvers. A captured port 53 lookup can
then use Xray's DNS rules before encryption. An app's own encrypted DNS can
still bypass this path. Check the effective tunnel DNS, port 53 capture and
lookup latency after changing networks. Remove the matching digest, refresh
the subscription and reconnect to restore native DoH. Link rotation also
ends the override.

For the Smart parallel DNS pilot, set the private data file
`happ_parallel_dns_account` to one immutable account ID. The selector rejects
`all` and requires both policies above. The existing Smart profile sends A
queries to the built-in Xray resolver, which queries the servers of the selected
group in parallel. Listed names stay on the VPN, even on failure. Other names
use the direct group. Each provider in the chosen group may see uncached
queries. The full and family profiles do not participate. Remove
the selector and refresh the subscription to revert, then reconnect.

Inside either Smart pilot, list subscriptions in the private data file
`happ_system_dns_devices` to use the system resolver for unlisted Smart A
lookups. Each line holds the lowercase SHA-256 hex digest of one subscription's
ASCII nonce. The file accepts up to 4096 bytes. An invalid list enables no
persistent overrides. Rotating the nonce ends that subscription's opt-in.
Remove a line to roll back one device, then refresh and reconnect it. VPN
names keep the isolated VPN group. An unlisted A lookup goes only to the OS,
with no public fallback in Xray. This does not cover auxiliary record types.
The effective OS resolver may point back to the tunnel. Verify the actual
resolver and routes separately on clients running a corporate VPN.

For a separate five-minute system resolver trial inside that pilot, the private file
`happ_system_dns_trial` accepts the SHA-256 hex digest of one subscription's
ASCII nonce, a space and a ten-digit Unix expiry in seconds. Only a matching
device with at most 300 seconds remaining gets `localhost` for unlisted Smart
A lookups. The listed VPN resolvers stay isolated. The native resolver can
itself belong to the tunnel. Confirm the actual network path on the client.
Expiry or removal ends the trial on subsequent downloads, leaving any
persistent opt-ins in effect. Cached profiles
still need a subscription refresh and reconnect on the client.

The private `happ_windows_tun_trial` file accepts one subscription nonce digest,
in the same lowercase SHA-256 form. It appends **Умный VPN · DNS системы** to
that device's ordinary Windows bundle. The trial uses an inline IPv4 Xray TUN
without an adapter DNS assignment or a catch-all port 53 rule. The two public
resolver addresses and the existing Smart domain rules still use WireGuard.
Remove the marker and refresh the subscription to withdraw the trial profile.

### Windows with a second IPv4 VPN

The private `happ_windows_system_dns_devices` file accepts one lowercase SHA-256
digest of a subscription's ASCII nonce per line. This opt-in takes precedence
over the inline TUN trial for ordinary Windows WireGuard bundles. It preserves
the list of modes and the Smart site list. Protected devices, other platforms,
comparison bundles and individual downloads keep their previous settings.
These Windows bundles keep the Smart domain list inline even when the device
uses a compact GeoSite list on other platforms. Xray uses the individual
domains to select the VPN resolvers.

The desktop client runs a sing-box TUN with one IPv4 address and no synthetic
DNS server. Two /1 routes leave more specific corporate routes in Windows.
Xray handles the selected profile through its loopback SOCKS listener. Its own
connections use the physical interface to prevent a routing loop. Connections
to 1.1.1.1 and 8.8.8.8 go through WireGuard. Windows still selects its DNS
servers. This mode does not promise private DNS for every site or cover native
IPv6 connectivity.

Refresh the subscription and reconnect. Verify the TUN has no IPv4 DNS
server, internal names still resolve, and both a listed site and an unlisted
site take their intended paths. Removing the digest restores the previous
server response. Refresh and reconnect, checking the desktop tunnel provider
and any locally retained custom tunnel settings.

#### Resolve Smart destinations again through the VPN

For a Windows bundle opted in above, save this policy in
`data/happ_windows_split_dns/<digest>.json` with directory mode 0700 and file
mode 0600. It replaces any private-zone policy for the same subscription.

```json
{"mode":"resolve-listed"}
```

Windows makes the initial lookup and may send names to multiple interfaces,
including local network DNS. This also applies to private names. No company
addresses or suffixes are needed. When Smart mode recognizes a listed hostname
in a connection, Xray looks up its IPv4 address again through WireGuard using
1.1.1.1 and then 8.8.8.8 if needed. The resolver list follows the current
Smart domain rules. Direct connections use the OS resolver and may resolve
the detected name again. The full VPN mode keeps the Windows resolver settings.

The second lookup can correct a wrong address once a connection reaches Happ.
It cannot fix a negative answer that prevents the application from connecting,
or recover a hostname hidden from the client. Native IPv6 can bypass this TUN.
Use the private-zone policy below when the initial queries need isolation.

Refresh and reconnect. Verify the corporate route, a direct control site and
a listed HTTPS site. For the latter, supply a reserved test IP to one client
request, keep certificate verification enabled and check the VPN route in
Happ. Restore the former policy or remove the file, then refresh and reconnect
to undo the change.

#### Private DNS zones for one Windows subscription

Windows can send the same question to several interfaces. The sing-box local
resolver can also skip a second VPN adapter that has no default gateway. Where
both behaviors have been observed, an operator can add a private policy under
`data/happ_windows_split_dns/<digest>.json` using the same digest as above.
Create the directory with mode 0700 and the policy with mode 0600. Keep real
addresses and suffixes out of source control. The subscription holder receives
them in the tunnel header. An example policy uses synthetic values.

```json
{"suffixes":["office.test","corp.test"],"servers":["10.0.0.53","10.0.0.54"]}
```

Use canonical domain suffixes and one to three distinct RFC 1918 IPv4 DNS
addresses. Verify private routes and TCP port 53 first. Missing policy files
retain the original Windows behavior. Invalid policies return HTTP 503 for
the selected Windows bundle so an update cannot silently remove split DNS.
The custom tunnel header grows with the Smart list. Check the aggregate
response header size through the normal subscription proxy and its fallback.
For Nginx the subscription locations can use `proxy_buffer_size 16k;` and
`proxy_buffers 8 8k;`. Test the configuration before a graceful reload.

Happ shares the tunnel across all modes. Its virtual DNS receives Windows
queries with strict routing enabled. Matching private names use TCP and
Windows routes to the private servers. A failed connection can try another
address. A negative answer is final. A private DNS socket that returns to the
tunnel is rejected. Other names on the current Smart list use the VPN.
Xray can retry listed A and AAAA questions on the second VPN resolver.
Other record types on the list use the first one. Unlisted names use the
local resolver. Traffic routing still follows the selected mode. This policy
does not control applications with their own encrypted DNS or route native
IPv6 internet traffic through the IPv4 tunnel.

Refresh and reconnect in Happ. Check private and listed names without the OS
cache, an ordinary site, and the actual outbound selected for each. Repeat
after another refresh. Remove the per-device JSON and refresh and reconnect
to restore the previous Windows tunnel. Recheck the policy if the private
network changes or the client starts honoring the OS split DNS rules itself.
