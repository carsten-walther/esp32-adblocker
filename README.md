# Acme DNS Shield

A **Pi-hole-style DNS ad-blocker** that runs on a **classic ESP32** (DevKit / WROOM, 4 MB flash) — *no PSRAM required*.
The supported target is `esp32dev`; the ESP8266 is no longer supported.

The trick everyone misses: you don't need to keep the blocklist in RAM. Store the
domains as **sorted 40-bit hashes in flash** and binary-search them. 140,000+ domains
fit in ~0.7 MB of flash and are matched in ~10 ms, using **~50 KB of RAM**.

```
query in ──▶ extract domain ──▶ FNV-1a hash (+ parent suffixes)
         ──▶ binary-search the flash hash table
              ├─ hit  ──▶ answer 0.0.0.0   (sinkholed)
              └─ miss ──▶ forward to upstream resolver, relay the reply
```

## Why this is interesting

Most ESP32 DNS sinkholes load the blocklist (domain *strings*) into RAM, so they
demand PSRAM. This project stores fixed **5-byte (40-bit) hashes in flash** instead:

| | string-in-RAM approach | this (hash-in-flash) |
|---|---|---|
| Hardware | ESP32 + PSRAM | ESP32, no PSRAM |
| 141k domains | ~2.5 MB of RAM | **0.67 MB of flash** |
| RAM used | most of it | **~50 KB** |
| Lookup | string compare | ~18 flash reads (~10 ms incl. WiFi RTT) |
| Collisions | n/a | 0 at 141k (1 at 537k) |

**Why 40 bits?** It's the sweet spot for this flash budget. Collisions follow the
birthday bound — at 141k domains you get ~0, at 537k about 1 (i.e. one unlucky
domain gets over-blocked). Dropping to 32 bits would save 20% of the flash but
cost ~7 collisions at 250k; going to 64 bits wastes 3 bytes per domain to solve
a problem you don't have.

The same trick scales with flash size: more flash holds proportionally more
hashes, and hashes in flash beat strings in PSRAM basically everywhere.

## Hardware

- Classic **ESP32** (DevKit / WROOM, 4 MB flash, **no PSRAM needed**): `pio run -e esp32dev -t upload` and `pio run -e esp32dev -t uploadfs`. Its temperature reading is uncalibrated, so treat it as approximate.
- Power it from a **stable USB source** (a phone charger or your router's USB port).
  Cheap/loose USB adapters can brown out the radio during WiFi transmit.

### Tuning for larger lists

The default list (~112k domains) resolves with no misses: the widest flash-index bucket
holds about 112 hashes, well inside the 256-hash scan window (`MAX_RANGE`). If you load a
much larger list, raise `INDEX_ENTRIES` and keep `MAX_RANGE >= ceil(domains / INDEX_ENTRIES)`
(set both in `build_flags`) — `inFlash()` clamps the bucket it scans to `MAX_RANGE`, so a
too-small value silently misses hashes.

## Build & flash (PlatformIO)

One USB flash to get going — after that, **firmware and blocklist both update over WiFi** (see below).

> ⚠️ Use a **current PlatformIO** — the VSCode PlatformIO extension's bundled core, or
> `pip install -U platformio` in a venv. The distro/apt `platformio` package (e.g. 4.3.4) is
> too old and fails with `AttributeError: ... 'resultcallback'` (issue #4). The platform version is
> pinned in `platformio.ini` (newer ones built a larger image that can overflow the OTA slot).

```bash
# 1. copy the secrets template (gitignored, stays local) and edit it:
#    - WIFI_SSID / WIFI_PASS are optional — leave the placeholders and use the
#      on-device setup portal instead (below).
#    - WEB_USER / WEB_PASS / OTA_PASS are NOT optional: they gate the dashboard's
#      state-changing endpoints (/ban, /addblock, /upload, /update, /setupdate,
#      /forgetwifi) and network OTA. Pick real values — these used to be wide
#      open to anyone on the LAN.
cp src/secrets.example.h src/secrets.h
#    then edit src/secrets.h

#    The product name shown in the dashboard and the setup page is BRAND_NAME in
#    platformio.ini (build_flags).

# 2. the blocklist hash table (default = StevenBlack base + Hagezi Light, ~100k entries,
#    WhatsApp/social safe) is built automatically by step 3 if data/blocklist.bin is
#    missing. Delete the file to rebuild it, edit custom_blocklist_sources in
#    platformio.ini to change the lists, or build it by hand:
python3 tools/build_blocklist.py data/blocklist.bin

# 3. flash firmware + the blocklist filesystem (the one and only USB flash)
pio run -t upload
pio run -t uploadfs

# 4. watch it boot, note the IP / open the dashboard
pio device monitor          # -> http://acme-dns.local
```

### Your own blocklists

`build_blocklist.py OUT.bin [SOURCE ...]` takes any mix of URLs and local files, in any of
these formats:

- **hosts files** — `0.0.0.0 ads.example.com tracker.example.com` (all domains on the line are included)
- **plain domain lists** — one domain per line
- **AdGuard / Adblock basic rules** — `||ads.example.com^` blocks, `@@||ok.example.com^`
  removes a domain (e.g. to mirror an AdGuard Home allowlist)

A blocked domain also blocks its subdomains. Rules a DNS hash list can't express (regex,
wildcards, `$` modifiers, cosmetic `##` rules) are skipped and counted. An `@@` rule only
un-blocks that exact entry — it can't carve a subdomain out of a blocked parent. If a source
can't be downloaded the build stops instead of silently producing a smaller list
(`--allow-missing` to override).

### WiFi setup (no re-flash needed)

If it can't connect (or you never set `secrets.h`), it starts an open access point
**`Acme-DNS-XXXX`** with a captive portal — join it from a phone, pick your network,
type the password, done. To move it to a new network later: click **Forget WiFi** on
the dashboard, or hold the **BOOT** button while powering on, and the setup portal
comes back. (`/forgetwifi` requires auth now, so it's no longer a bare URL you can
just visit — see Security below.)

The setup AP always runs at 8.5 dBm. To pin the station's TX power (ESP32 only), build with
e.g. `-DWIFI_TX_POWER=WIFI_POWER_8_5dBm` in `build_flags`.

## Over-the-air updates (no more USB)

The dashboard at **http://acme-dns.local** does it all:

- **Blocklist** — drop a freshly built `blocklist.bin` into *Blocklist → Upload*, or set a
  URL under *Remote auto-update* and the device pulls a prebuilt `blocklist.bin`
  on a schedule.
- **Firmware** — upload `.pio/build/esp32dev/firmware.bin` under *Firmware → OTA update*; the
  device verifies it and reboots into the new image. Or push over WiFi from the CLI:
  ```bash
  pio run -t upload --upload-port acme-dns.local --upload-protocol espota
  ```

**4 MB flash tradeoff:** firmware OTA needs *two* app slots, which leaves ~1.3 MB for the
blocklist (**~250k domains max**). The aggressive 537k "ultimate" list only fits the
single-app partition table (no firmware OTA). Pick your tradeoff in `partitions.csv`.

## Security

The dashboard page itself (`/`) is open, but `/stats.json` (client IPs and MACs are
personal data) and every state-changing endpoint require **HTTP Basic Auth**
(`WEB_USER`/`WEB_PASS` from `secrets.h`). The browser asks for the login once when the
dashboard loads. State-changing endpoints:

- `/ban`, `/addblock`, `/unblock`, `/forgetwifi`
- `/upload`, `/update` (blocklist and firmware OTA)
- `/setupdate`, `/fetchnow`

Network OTA (`ArduinoOTA`, e.g. `pio run -t upload --upload-port acme-dns.local
--upload-protocol espota`) requires `OTA_PASS` from the same file.

Without this, anyone who could reach the device on the LAN could reflash it
with arbitrary firmware or rewrite the blocklist with zero credentials — worth
knowing given the device sits in the path of every DNS query on your network.
Custom blocked-domain names are also HTML-escaped before being rendered on the
dashboard, closing a stored-XSS path where a domain string containing markup
(added via `/addblock`) would otherwise execute in the viewing browser.

**Basic Auth here is a LAN-trust-boundary control, not encryption.** Everything
is plain HTTP on :80 — this chip has no realistic budget to run a TLS server.
Basic Auth credentials are base64 (not encrypted) and sent on every authenticated
request; anyone who can already sniff your LAN traffic (open/guest WiFi, ARP
spoofing) can read them off the wire. This hardens against the common case —
another device on your network hitting the API with no credentials at all, or a
browser tab CSRF'ing it — not against an on-path network attacker.

**CSRF via cached Basic Auth:** browsers auto-attach cached Basic Auth
credentials to *any* subsequent request to an already-authenticated origin —
including one triggered by a totally unrelated page the same browser visits
later (e.g. `<img src="http://acme-dns.local/forgetwifi">`, no JS required).
That would let any webpage silently drive this API once you've logged into the
dashboard once, regardless of who's on your LAN. Every mutating endpoint above
now also requires a custom `X-Requested-With` header, which a plain
`<img>`/auto-submitted `<form>` CSRF can't attach (only same-origin `fetch()`
can, which is what the dashboard's own JS does) — this is why `/forgetwifi` is
no longer a bare URL you can visit directly; use the dashboard button instead.

**Default credentials:** if `secrets.h` still has the placeholder
`CHANGE_ME_WEB_PASSWORD` / `CHANGE_ME_OTA_PASSWORD` values from
`secrets.example.h`, the device boots with a "password" that's public (it's
sitting in this repo's example file). The firmware logs a warning over serial
and shows a banner on the dashboard when this is the case. With the placeholder
`WEB_PASS` all state-changing web endpoints (including `/upload` and `/update`)
are **locked** and answer `403` until you set a real value in `secrets.h` and
reflash. DNS keeps working. `ArduinoOTA` is not locked this way: it still starts
with the placeholder `OTA_PASS`, so set that one too.

**Login throttle:** 5 wrong dashboard logins in a row from one IP lock that IP out for
60 s (HTTP 429). A request without credentials (the browser's first try before the
login prompt) is not counted.

Out of scope for now: the WiFi setup portal's access point (`Acme-DNS-XXXX`)
is still open (unencrypted) by design — it needs to be joinable without knowing
a password first. The real WiFi password you type into the portal is only as
safe as that local radio link during the brief setup window.

## Query log

The **Log** tab shows the last 256 queries: time, client IP, domain and result (allowed,
blocked, from cache, banned client, rate-limited), with a filter for blocked/allowed and a
text search. It is **off by default and off again after every restart**. Switch it on in the
tab; switching it off wipes it, and *Clear* empties it.

- The log lives only in RAM (a 15 KB heap buffer that exists only while logging is on); nothing
  is written to flash. `LOG_ENTRIES` (256) and `LOG_DOMAIN_LEN` (48, longer domains are cut)
  can be changed in `build_flags`.
- `/log.json` needs the dashboard login, like `/stats.json`; `/logcfg` (`?on=1|0`, `?clear=1`)
  needs login plus the CSRF header.
- Domains appear lowercase and without `www.` (the DNS parser normalizes them) and only for
  queries that clients actually send to this box; a browser using DNS-over-HTTPS bypasses it.
- **Privacy:** the log shows which client asked for which site. In a customer or office
  network that needs a legal basis, notice to the users and a retention rule; have the
  responsible person check that before enabling it.

## Home Assistant (REST)

[`homeassistant/acme_dns.yaml`](homeassistant/acme_dns.yaml) is a ready-made Home Assistant
package, no add-on or custom integration needed. It polls `/stats.json` every 30 s and creates:

- **Switch** `Acme DNS blocking` (off = paused until re-enabled) and a binary sensor for the
  current state, plus a `problem` binary sensor that is on while default credentials are in use
- **Sensors:** blocked / allowed queries, blocklist size, client count, pause remaining, WiFi
  signal, temperature, free memory, uptime, upstream DNS, blocklist update status, and the
  resolver counters (cache hits, upstream timeouts, failovers, rate-limited, non-LAN dropped)
- **REST commands** `rest_command.acme_dns_pause` (`data: {seconds: 1800}`, 0 = until
  re-enabled) and `rest_command.acme_dns_resume` for scripts and automations

Setup is described at the top of the file (copy it into `packages/`, set the device IP, add
`acme_dns_user` / `acme_dns_password` to `secrets.yaml`). The device needs a real `WEB_PASS`:
with the placeholder, `/pause` and `/resume` stay locked (403). Using the IP instead of
`acme-dns.local` avoids mDNS problems inside Home Assistant. The same endpoints work from
anything else, e.g. `curl -u USER:PASS -H 'X-Requested-With: acme-dns' 'http://<device-ip>/pause?s=300'`.

## Reliability

- **Watchdog:** the web/OTA loop and the DNS task must each check in within 30 s, or the
  chip reboots. A blocking blocklist download or upload keeps feeding it.
- **WiFi loss:** if WiFi stays down for 5 minutes the device reboots (and, if it still can't
  join, falls back to the setup portal).
- **OTA rollback:** a firmware image flashed over the air (dashboard or `espota`) stays
  *pending* until the device has had WiFi for 60 s. If it crashes, hangs or never reaches
  WiFi, the bootloader returns to the previous image on the next reset. Images flashed
  over USB are not affected. This relies on the Arduino core's prebuilt libraries having
  `CONFIG_APP_ROLLBACK_ENABLE` set (it is in the pinned version).

## Use it

Point a device's DNS at the box's IP, or add it as a **secondary resolver** behind
your main DNS.

**Upstream resolver:** allowed lookups go to Quad9 by default. You can change it under
**UPSTREAM DNS** on the dashboard (presets, any IPv4, or "use router's DNS"). Keep a public
resolver if this box is the *backup* for a Pi-hole/AdGuard your router hands out, because
forwarding to it would fail exactly when the backup is needed. (From China, AliDNS
`223.5.5.5` is much faster than Quad9; see #47.)

**How forwarding works:** allowed lookups are forwarded without blocking the main
loop, and DNS runs in its own FreeRTOS task, so a slow web client can never stall it
(shared state is guarded by one mutex). Up to 16 queries (`MAX_PENDING`) wait for their upstream reply at the same
time and are matched back by a random transaction ID, question section and source
address, so a late reply can never reach the wrong client. Answers are cached
(32 entries, `RESP_CACHE_ENTRIES`, at most 5 minutes; NOERROR answers plus
NODATA/NXDOMAIN that carry an SOA, using the RFC 2308 negative TTL) and served with
their TTLs reduced by the cached age. Blocklist
uploads and remote updates keep answering DNS while they run; only the HTTPS
connect/handshake of a remote fetch still blocks for a few seconds. There is no
TCP/53 fallback.

**Per-client limits:** each client gets a token bucket (`RATE_QPS`=100 queries/s sustained,
`RATE_BURST`=300) and may hold at most half of the pending-query table (`MAX_PENDING / 2`).
Excess queries are dropped; the dashboard counts them as *Rate-limited*. A router or another
DNS forwarder that relays your whole LAN through this box counts as one client, so raise the
limits (`build_flags`) if that is your setup.

**Secondary resolver (failover):** optionally set a second upstream on the dashboard.
A query that gets no reply within 0.8 s is also sent to it (as a plain query without
EDNS). After 3 such failovers in a row the box assumes the primary is down and sends
every new query to both until the primary answers again.

**Who may ask:** only clients with a private source address (10/8, 172.16/12,
192.168/16, 169.254/16, 127/8 and 100.64/10 for CGNAT/Tailscale) are answered; everything
else is dropped silently. This keeps the box from becoming an open resolver if port 53 is
ever forwarded from the WAN. Clients behind a routed VLAN with public addresses would be
dropped too.

**IPv6:** this resolver answers over IPv4. If your router also advertises an IPv6 DNS
server (RDNSS/DHCPv6), devices may use that and bypass the blocker, so turn it off or point
it elsewhere on the router.

Test:

```bash
dig @<device-ip> doubleclick.net   # -> 0.0.0.0  (blocked)
dig @<device-ip> github.com        # -> real IP  (forwarded)
```

## Gotchas (learned the hard way)

- **PlatformIO needs Python 3.10-3.14.** With a newer system Python (e.g. 3.15 from
  Homebrew) `pio run` stops with "Python version must be ..."; use the venv of the
  PlatformIO extension (`~/.platformio/penv/bin/pio`) or a supported Python.
- DNS clients add an **EDNS OPT** record; a blocked reply must contain only the
  question + answer (ANCOUNT=1, NSCOUNT=ARCOUNT=0) or it's malformed.

## Done / how it could grow

- ✅ Web dashboard — per-client block/allow counts, ban a client, add custom domains
- ✅ mDNS (`acme-dns.local`) for discovery
- ✅ OTA — firmware + blocklist update over WiFi, plus scheduled remote blocklist pulls
- ✅ Captive-portal WiFi setup (no hardcoded creds)
- ✅ Weekly blocklist release + validated updates (a bad download never replaces a working list)
- ✅ Configurable upstream resolver
- ✅ Secondary upstream (failover), negative answer caching, LAN-only clients, dashboard counters (cache hits, timeouts, failovers)
- ✅ ESP32-only: DNS in its own task, task watchdog (30 s) and reboot after 5 min without WiFi, automatic rollback of an OTA image that does not reach WiFi, per-client rate limit, dashboard login throttle
- ⬜ One-click browser web-installer (built in `docs/`, needs hosting again)
- ✅ DNS answer cache + non-blocking forwarding (#40, #47)
- ⬜ Smaller on-flash format (#3/#21): 3-byte suffixes, ~40% more domains per MB
- ⬜ Act as the DHCP server (hand itself out as DNS) for true plug-and-play
