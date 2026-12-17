# Adblocker Shield

**English** · [Deutsch](README.de.md)

A **Pi-hole-style DNS ad blocker** that runs on a **classic ESP32** (DevKit / WROOM, 4 MB flash) — *without PSRAM*.
The supported target is `esp32dev`; the ESP8266 is no longer supported.

The trick most people miss: the blocklist does not have to live in RAM. Domains are stored
as **40-bit hashes in flash** (3 bytes per entry plus a bucket table) and searched with a
bucket lookup. Over 140,000 domains fit into about 0.6 MB of flash and are found in about
10 ms — using **about 50 KB of RAM**.

```
Query ──▶ extract domain ──▶ FNV-1a hash (+ parent suffixes)
      ──▶ bucket lookup in the hash table in flash
           ├─ hit ──▶ answer 0.0.0.0   (sinkhole)
           └─ no hit ──▶ forward to upstream resolver, return the answer
```

The ESP32 sits **only in the DNS path**: the actual web traffic (HTTP/HTTPS) still runs directly between client and router; the ESP32 only sees the small DNS packets (UDP, usually under 100 bytes).

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant E as ESP32 (DNS Shield)
    participant U as Upstream DNS (e.g. Quad9)
    participant R as Router
    participant W as Web server

    C->>E: DNS query: "ads.example.com"?
    alt Domain is in the blocklist
        E-->>C: 0.0.0.0 (sinkhole)
        Note over C,W: No connection is made, the ad is never loaded
    else Answer is in the cache
        E-->>C: Stored answer (TTL reduced)
    else Domain allowed, not cached
        E->>U: Forward query (new transaction ID)
        U-->>E: Answer with IP address
        E-->>C: Answer to the client (and store in cache)
    end

    opt Domain was resolved
        C->>R: HTTP/HTTPS traffic straight to the IP
        R->>W: Forwarded to the internet
        W-->>C: Web page (bypassing the ESP32)
    end
```

## Why this is interesting

Most ESP32 DNS sinkholes load the blocklist (domain *strings*) into RAM and therefore need
PSRAM. This project stores **40-bit hashes in flash** instead. The upper 16 bits select a
bucket, only the lower 24 bits (3 bytes) are stored per entry in the file; in addition there
is a fixed bucket table of about 192 KB:

| | Strings in RAM | this approach (hashes in flash) |
|---|---|---|
| Hardware | ESP32 + PSRAM | ESP32, no PSRAM |
| 141k domains | about 2.5 MB RAM | **0.62 MB flash** |
| RAM use | the largest part | **about 50 KB** |
| Lookup | string comparison | 2 flash reads (bucket table, bucket entries) |
| Collisions | n/a | 0 at 141k (1 at 537k) |

**Why 40 bits?** It is the best trade-off for this flash budget. Collisions follow the
birthday bound — at 141k domains there are about 0, at 537k about 1 (one unlucky domain is
blocked by mistake). 32 bits would save a third of the entry data but cause about 7
collisions at 250k; 64 bits waste 3 bytes per domain to solve a problem you do not have.

**File format (v2):** 16-byte header (magic `ADBL`, version, entry count, CRC32), bucket
table, entries. Compared with the earlier flat 5-byte format the file is smaller from about
98k entries: only slightly for the default list (about 112k), about 24 % at 250k, about 33 %
at 537k. The specification is at the top of `tools/build_blocklist.py`. The firmware no
longer reads old files in the 5-byte format (see below).

The approach scales with flash size: more flash holds proportionally more hashes, and
hashes in flash beat strings in PSRAM almost everywhere.

## Hardware

- Classic **ESP32** (DevKit / WROOM, 4 MB flash, **no PSRAM needed**): `pio run -e esp32dev -t upload` and `pio run -e esp32dev -t uploadfs`. The temperature reading is not calibrated and therefore only an approximation.
- Power it from a **stable USB source** (phone charger or the router's USB port).
  Cheap or flaky USB power supplies can push the radio into a brown-out while it transmits WiFi.

### Activity LEDs (optional)

A red and a green LED show the queries in real time. Active high, each GPIO →
series resistor (about 330 Ω) → LED → GND:

- **GPIO 26, red:** blocked queries and queries from banned clients
- **GPIO 25, green:** allowed queries and answers from the cache

Each query lights its LED for 40 ms (without slowing down the DNS task); when idle both are
off, under heavy traffic the LED is lit almost constantly. Rate-limited queries do not
light up. At power-on, red and then green light up briefly (250 ms each) so you can check
the wiring. Pins and pulse length can be changed via `build_flags`:
`-DLED_BLOCKED_PIN=26`, `-DLED_ALLOWED_PIN=25`, `-DLED_PULSE_MS=40`. A pin of `-1` disables
that LED. The environments with and without LEDs are listed in the table under [Build variants](#build-variants).

### Build variants

LEDs and display can be chosen independently; there is one environment per combination:

| Environment          | LEDs | OLED |
|----------------------|------|------|
| `esp32dev` (default) | no   | no   |
| `esp32dev-led`       | yes  | no   |
| `esp32dev-oled`      | no   | yes  |
| `esp32dev-led-oled`  | yes  | yes  |

```bash
pio run -e <environment> -t upload
```

### Status display (optional)

A **128×32 pixel SSD1306 OLED** (I²C) shows the state of the device without a browser:

```
192.168.1.42
Blk 12.3k Ok 987.6k
Blocked 1%  -62dBm
Up 3d04h 141.2k dom
```

Lines: IP address (where the dashboard lives), blocked and allowed queries, share of blocked
queries with the WiFi signal strength, and finally the state (`PAUSED 31m left`,
`NO BLOCKLIST`, or uptime with list size). The display is refreshed once a second in the
Arduino `loop()`; the DNS task is left alone.

Wiring: `VCC` → 3V3, `GND` → GND, `SDA` → GPIO 21, `SCL` → GPIO 22. Build and flash with
a dedicated environment (the default environment contains no display code), see
[Build variants](#build-variants), e.g. `pio run -e esp32dev-led-oled -t upload`.

Customise via `build_flags`: `-DOLED_ADDR=0x3D` (different I²C address), `-DOLED_SDA=..` / `-DOLED_SCL=..`
(different pins) and `-DOLED_TIMEOUT_S=600` (switch the display off after 10 minutes, the BOOT button wakes it).
Without a timeout it stays on permanently; the text then shifts by a few pixels every minute
to reduce burn-in.

### Larger lists

There is nothing to adjust: the 65,536 buckets are fixed in the format. A bucket with up to
`MAX_RANGE` (256) entries is read and scanned in one go; a bigger one (with the default list
the average is about 2 entries) is searched by binary search in flash. So no hashes are
missed. The format's upper limit is 16.7 million entries (24-bit offsets); in practice flash
runs out earlier.

## Build & flash (PlatformIO)

Flash once via USB, then it runs — afterwards **firmware and blocklist are updated over WiFi** (see below).

> ⚠️ Use a **current PlatformIO** — the bundled core of the VSCode PlatformIO extension
> or `pip install -U platformio` in a venv. The distro/apt package `platformio` (e.g. 4.3.4) is
> too old and fails with `AttributeError: ... 'resultcallback'` (issue #4). The platform version is
> pinned in `platformio.ini` (newer versions produced a larger image that can overflow the OTA slot).

```bash
# 1. Copy the secrets template (in .gitignore, stays local) and edit it:
#    - WIFI_SSID / WIFI_PASS are optional – leave the placeholders and use the
#      setup portal on the device instead (see below).
#    - WEB_USER / WEB_PASS / OTA_PASS are NOT optional: they protect the
#      state-changing endpoints of the dashboard (/ban, /addblock, /upload, /update,
#      /setupdate, /forgetwifi) and the network OTA. Choose real values – these
#      used to be open to everyone on the LAN.
cp src/secrets.example.h src/secrets.h
#    then edit src/secrets.h

#    The product name in the dashboard and on the setup page is BRAND_NAME in
#    platformio.ini (build_flags).

# 2. The blocklist hash table (default = StevenBlack Base + Hagezi Light, about 100k entries,
#    WhatsApp/social safe) is built automatically by step 3 if
#    data/blocklist.bin is missing. Delete the file to rebuild, change
#    custom_blocklist_sources in platformio.ini to switch lists, or build it by hand:
python3 tools/build_blocklist.py data/blocklist.bin

# 3. Flash firmware + blocklist file system (the only USB flash)
pio run -t upload
pio run -t uploadfs

# 4. Watch the boot, note the IP / open the dashboard
pio device monitor          # -> http://adblocker.local
```

### Custom blocklists

`build_blocklist.py OUT.bin [SOURCE ...]` accepts any mix of URLs and local files in these
formats:

- **Hosts files** – `0.0.0.0 ads.example.com tracker.example.com` (all domains on the line are taken)
- **Plain domain lists** – one domain per line
- **AdGuard/Adblock basic rules** – `||ads.example.com^` blocks, `@@||ok.example.com^`
  removes a domain (e.g. to mirror an AdGuard Home allowlist)

A blocked domain also blocks its subdomains. Rules that a DNS hash list cannot express
(regex, wildcards, `$` modifiers, cosmetic `##` rules) are skipped and counted. An `@@` rule
only lifts exactly that entry – it cannot be used to carve a subdomain out of a blocked
parent domain. If a source cannot be downloaded, the build aborts instead of silently
producing a smaller list (overridable with `--allow-missing`).

### WiFi setup (without reflashing)

If the device cannot connect (or you never set `secrets.h`), it starts an open access
point **`Adblocker-XXXX`** with a captive portal – join with a phone, pick the network,
enter the password, done. To move it to another network later: click **Forget WiFi** in the
dashboard, or hold the **BOOT** button while powering on; the setup portal then appears again.
(`/forgetwifi` now requires authentication and is no longer a simple URL you can open – see
the Security section.)

The setup portal and the dashboard are available in **English and German**. The language
follows the browser; the dashboard also has an EN/DE switch in the header (the choice is
stored in the browser).

The setup AP always transmits at 8.5 dBm. To set the station's transmit power (ESP32
only), build e.g. with `-DWIFI_TX_POWER=WIFI_POWER_8_5dBm` in `build_flags`.

## Over-the-air updates (no more USB)

The dashboard at **http://adblocker.local** does everything:

- **Blocklist** – upload a freshly built `blocklist.bin` under *Blocklist → Manual upload*,
  or enter a URL under *Automatic update*, and the device fetches a prebuilt
  `blocklist.bin` on a schedule.
- **Firmware** – upload `.pio/build/esp32dev/firmware.bin` under *System → Firmware update*;
  the device verifies it and boots into the new image. Or via CLI over WiFi:
  ```bash
  pio run -t upload --upload-port adblocker.local --upload-protocol espota
  ```

**Trade-off at 4 MB flash:** firmware OTA needs *two* app slots, which leaves about 1.3 MB for
the blocklist (**max. about 370k domains** in the 3-byte format, previously about 250k; a
theoretical value, without LittleFS overhead and without room for uploading a new list in
parallel). The aggressive "Ultimate" list with 537k entries only fits the partition table
with a single app (no firmware OTA). You decide the trade-off in `partitions.csv`.

**Migrating from the old 5-byte format:** A firmware update does not change the file system.
A device with an old `blocklist.bin` forwards everything without blocking afterwards and
reports this on the serial console until you upload or fetch a new list. An old
`data/blocklist.bin` in the project stops `pio run -t uploadfs` with an error message;
delete it and it is rebuilt. Uploaded or fetched files are checked for header, size,
bucket table and CRC32; old files are rejected.

**Name resolution when fetching:** Fetching a remote URL resolves host names through the
upstream resolvers configured in the dashboard, not through the DHCP DNS of the router. Some
routers do not answer DNS queries at all (the fetch then failed with `HTTP -1`). On an error
"Last result" shows the reason in plain text, and the serial console additionally shows free
heap and the DNS servers used.

### Publishing the blocklist automatically (GitHub Actions)

`.github/workflows/blocklist.yml` builds the default list every Monday (and on demand under
*Actions → blocklist → Run workflow*) and stores it as an asset of a rolling release with the
tag `blocklist`. Enter this URL in the dashboard under *Automatic update*:

```
https://github.com/<owner>/<repo>/releases/download/blocklist/blocklist.bin
```

Start the workflow by hand the first time so the file exists. The workflow only publishes if
the list is v2, has at least 50,000 entries and is at most 680,000 bytes (that is how much
the file system can safely hold twice during the swap; the limit is in the workflow). GitHub
pauses scheduled workflows after 60 days without repository activity.

## Security

The dashboard page itself (`/`) is open, but `/stats.json` (client IPs and MACs are
personal data) and every state-changing endpoint require **HTTP Basic Auth**
(`WEB_USER`/`WEB_PASS` from `secrets.h`). The browser asks for the credentials once when
loading the dashboard. State-changing endpoints:

- `/ban`, `/addblock`, `/unblock`, `/forgetwifi`, `/restart`
- `/upload`, `/update` (blocklist and firmware OTA)
- `/setupdate`, `/fetchnow`

Network OTA (`ArduinoOTA`, e.g. `pio run -t upload --upload-port adblocker.local
--upload-protocol espota`) requires `OTA_PASS` from the same file.

Without this protection anyone who can reach the device on the LAN could reflash it with
arbitrary firmware or overwrite the blocklist without credentials – relevant because the
device sits in the path of every DNS query of your network. Custom blocked domain names are
also HTML-escaped before they are shown in the dashboard. This closes a stored-XSS path in
which a domain string containing markup (added via `/addblock`) would otherwise be executed
in the viewer's browser.

**Basic Auth here is a control at the LAN trust boundary, not encryption.** Everything runs
over unencrypted HTTP on port 80 – this chip has no realistic budget for a TLS server.
Basic Auth credentials are Base64 (not encrypted) and are sent with every authenticated
request; anyone who can already read your LAN traffic (open/guest WiFi, ARP spoofing) can
read them directly. This protects against the usual case – another device on the network
calling the API without any credentials, or a browser tab driving it via CSRF – not against
an attacker in the network path.

**CSRF via cached Basic Auth:** Browsers attach cached Basic Auth credentials to *every*
further request to an already authenticated origin – including requests triggered by a
completely unrelated page in the same browser (e.g.
`<img src="http://adblocker.local/forgetwifi">`, without any JS). Any web page could thus
silently control the API once you have logged in to the dashboard – no matter who else is on
the LAN. Every state-changing endpoint listed above therefore additionally requires its own
`X-Requested-With` header, which a plain `<img>`/auto-submitted `<form>` cannot set (only a
same-origin `fetch()`, as used by the dashboard's JS). That is why `/forgetwifi` is no longer
a simple URL you can open directly; use the button in the dashboard instead.

**Default credentials:** If `secrets.h` still contains the placeholders
`CHANGE_ME_WEB_PASSWORD` / `CHANGE_ME_OTA_PASSWORD` from `secrets.example.h`, the device
boots with a "password" that is public (it is in the example file of this repo). The firmware
then prints a warning on the serial port and shows a banner in the dashboard. With the
placeholder `WEB_PASS` all state-changing web endpoints (incl. `/upload` and `/update`) are
**locked** and answer with `403` until you set a real value in `secrets.h` and reflash. DNS
keeps working. `ArduinoOTA` is not locked this way: it also starts with the placeholder
`OTA_PASS`, so set that one too.

**The remote blocklist update is not authenticated:** The fetch does not verify the TLS
certificate (`setInsecure()`) and also accepts `http://`. Anyone in the network path between
device and source can slip in a list that blocks nothing or blocks legitimate domains. The
CRC32 in the file format only protects against transmission errors, not against tampering.
They cannot flash firmware this way (that requires login or `OTA_PASS`). Use the feature only
on a network you trust, or upload the list manually via the dashboard instead.

**Login throttle:** 5 wrong dashboard logins in a row from one IP lock that IP out for 60 s
(HTTP 429). A request without credentials (the browser's first try before the login prompt)
does not count.

Not covered for now: the access point of the WiFi setup portal (`Adblocker-XXXX`) is
deliberately open (unencrypted) because it has to be joinable without a prior password. The
real WiFi password you enter in the portal is only as safe as this local radio link during
the short setup window.

## Query log

The **Log** tab shows the last 256 queries: time, client IP, domain and result (allowed,
blocked, from cache, banned client, rate-limited), with a blocked/allowed filter and a text
search. It is **off by default and off again after every restart**. You switch it on in the
tab; switching it off clears it, *Clear* clears it as well.

- The log lives in RAM only (a 15 KB heap buffer that only exists while logging is on);
  nothing is written to flash. `LOG_ENTRIES` (256) and `LOG_DOMAIN_LEN` (48, longer domains
  are truncated) can be changed in `build_flags`.
- `/log.json` requires the dashboard login like `/stats.json`; `/logcfg` (`?on=1|0`,
  `?clear=1`) requires login plus the CSRF header.
- Domains appear lowercase and without `www.` (the DNS parser normalises them) and only for
  queries that clients actually send to this device; a browser using DNS-over-HTTPS bypasses it.
- **Privacy:** The log shows which client looked up which site. In a customer or office
  network this needs a legal basis, information for the users and a retention rule; have the
  responsible body check this before switching it on.

## Home Assistant (REST)

[`homeassistant/adblocker.yaml`](homeassistant/adblocker.yaml) is a ready-made Home Assistant
package, without an add-on or custom integration. It polls `/stats.json` every 30 s and creates:

- a **switch** `Adblocker blocking` (off = paused until re-enabled) and a binary sensor for
  the current state, plus a `problem` binary sensor that is on while default credentials are in use
- **sensors:** blocked / allowed queries, blocklist size, client count, remaining pause time,
  WiFi signal, temperature, free memory, uptime, upstream DNS, status of the blocklist
  update, and the resolver counters (cache hits, upstream timeouts, failovers, rate-limited,
  non-LAN dropped)
- **REST commands** `rest_command.adblocker_pause` (`data: {seconds: 1800}`, 0 = until
  re-enabled) and `rest_command.adblocker_resume` for scripts and automations

The setup is described at the top of the file (copy into `packages/`, set the device IP, add
`adblocker_user` / `adblocker_password` to `secrets.yaml`). The device needs a real
`WEB_PASS`: with the placeholder `/pause` and `/resume` stay locked (403). Using the IP
instead of `adblocker.local` avoids mDNS problems inside Home Assistant. The same endpoints
work from anything else, e.g.
`curl -u USER:PASS -H 'X-Requested-With: adblocker' 'http://<device-ip>/pause?s=300'`.

## Reliability

- **Watchdog:** The web/OTA loop and the DNS task must each report in within 30 s, otherwise
  the chip restarts. A blocking blocklist download or upload keeps feeding it.
- **WiFi outage:** If WiFi stays away for 5 minutes, the device restarts (and, if it still
  cannot connect, falls back to the setup portal). In the setup portal a device that is
  already configured (credentials in storage or in `secrets.h`) restarts after 3 minutes
  without a user and tries WiFi again; as long as a device is connected to the portal WiFi,
  it stays in the portal.
- **Restart:** *System → Maintenance → Restart* in the dashboard restarts the device and
  reloads the page by itself afterwards. DNS is unavailable for a few seconds.
- **OTA rollback:** A firmware image flashed via OTA (dashboard or `espota`) stays *pending*
  until the device has had WiFi for 60 s. If it crashes, hangs or never reaches WiFi, the
  bootloader returns to the previous image on the next reset. Images flashed via USB are not
  affected. This requires `CONFIG_APP_ROLLBACK_ENABLE` to be set in the precompiled libraries
  of the Arduino core (true for the pinned version).

## Usage

On a single device, set the DNS to the device's IP, or add it as a **secondary resolver**
behind your main DNS.

The dashboard shows the device's IP under *Network → Use this device as DNS* and explains how
to enter it as DNS in your router's DHCP settings. Keep a public resolver there as the second
entry so name resolution keeps working if the device fails.

**Upstream resolver:** Allowed queries go to Quad9 by default. You can change this in the
dashboard under **Upstream DNS** (presets, any IPv4, or "Router's DNS"). Keep a public
resolver if this device is the *backup* for a Pi-hole/AdGuard that your router hands out,
because forwarding there would fail exactly when the backup is needed. (From China, AliDNS
`223.5.5.5` is much faster than Quad9; see #47.)

**Decision path of a query:**

```mermaid
flowchart TD
    A([DNS query<br/>UDP port 53]) --> B{Source address<br/>private?}
    B -- no --> X1([dropped<br/>no open resolver])
    B -- yes --> C{Rate limit<br/>exceeded?}
    C -- yes --> X2([dropped<br/>dashboard: Rate-limited])
    C -- no --> D{Client banned or<br/>domain in blocklist?}

    D -- yes --> S([Answer 0.0.0.0<br/>red LED])
    D -- no --> E{Answer in<br/>cache?}

    E -- yes --> K([Answer from cache<br/>green LED])
    E -- no --> F{Client already has<br/>8 queries pending?}

    F -- yes --> X3([dropped<br/>client retries])
    F -- no --> G[Send to upstream<br/>pending table, max. 16 at once<br/>after 0.8 s also to 2nd upstream,<br/>if configured]
    G --> H{Answer within<br/>3 s?}
    H -- no --> X4([timeout<br/>client retries])
    H -- yes --> I[Check transaction ID, question<br/>and sender]

    I --> M[Cache the answer<br/>max. 5 minutes]
    M --> N([Answer to client<br/>green LED])
```

**How forwarding works:** Allowed queries are forwarded without blocking the main loop, and
DNS runs in its own FreeRTOS task so a slow web client can never hold it up (shared state is
protected by a mutex). Up to 16 queries (`MAX_PENDING`) wait for their upstream answer at
the same time and are matched by a random transaction ID, the question section and the source
address, so a late answer can never reach the wrong client. Answers are cached (32 entries,
`RESP_CACHE_ENTRIES`, at most 5 minutes; NOERROR answers as well as NODATA/NXDOMAIN with SOA,
using the negative TTL per RFC 2308) and delivered with TTLs reduced by the cache age.
Blocklist uploads and remote updates keep answering DNS while they run; only the HTTPS
connect/handshake of a remote fetch still blocks for a few seconds. There is no TCP/53
fallback.

**Per-client limits:** Each client gets a token bucket (`RATE_QPS`=100 queries/s sustained,
`RATE_BURST`=300) and may occupy at most half of the pending table (`MAX_PENDING / 2`).
Excess queries are dropped; the dashboard counts them as *Rate-limited*. A router or other
DNS forwarder that sends your whole LAN through this device counts as one client; raise the
limits in that case (`build_flags`).

**Secondary resolver (failover):** Optionally you can set a second upstream in the
dashboard. A query that gets no answer within 0.8 s is additionally sent there (as a plain
query without EDNS). After 3 such failovers in a row the device assumes the primary upstream
is down and sends every new query to both until the primary answers again.

**Who may ask:** Only clients with a private source address (10/8, 172.16/12, 192.168/16,
169.254/16, 127/8 and 100.64/10 for CGNAT/Tailscale) are answered; everything else is
silently dropped. This keeps the device from becoming an open resolver if port 53 is ever
forwarded from the WAN. Clients behind a routed VLAN with public addresses would be dropped
as well.

**IPv6:** This resolver answers over IPv4. If your router additionally announces an IPv6 DNS
server (RDNSS/DHCPv6), devices may use that one and bypass the blocker; switch that off at
the router or point it elsewhere.

Test:

```bash
dig @<device-ip> doubleclick.net   # -> 0.0.0.0  (blocked)
dig @<device-ip> github.com        # -> real IP (forwarded)
```

## Development

- **Dashboard sources:** `src/web/index.html`, `style.css` and `app.js`. They are embedded
  into the firmware via `board_build.embed_txtfiles`; when serving, `main.cpp` fills in the
  placeholders `%BRAND%`, `%STYLE%` and `%SCRIPT%`, and the browser receives a single
  document. Check the script with `node --check src/web/app.js`.
- **Languages:** The dashboard texts are in the `I18N` dictionary at the top of
  `src/web/app.js` (`en` and `de`); static texts in `index.html` carry `data-i18n` /
  `data-i18n-html` / `data-i18n-ph` attributes, dynamic ones go through `tr('key')`. A missing
  key falls back to English. Status strings that the firmware sends (blocklist update, DNS source)
  are mapped in `STATUS` / `DNS_SRC`; unknown ones are shown unchanged. The setup portal texts are in `PORTAL_I18N` in `src/main.cpp`.
  A new language needs a new block in `I18N` (and a way to select it, the header button only
  toggles between two languages).
- **Tests:** `python3 tools/test_build_blocklist.py` (builder) and
  `python3 tools/test_blocklist_format.py` (firmware lookup and validation, compiles
  `src/blocklist_format.h` with the host `c++`; skipped without a compiler).
- **CI:** `.github/workflows/build.yml` runs the tests, builds the firmware and fails if the
  image is above 95 % of the OTA slot (currently about 87.5 %), so the firmware does not
  silently outgrow its partition.
- **Compiler:** The firmware is built without C++ exceptions (`-fno-exceptions` and related
  flags in `platformio.ini`); this saves about 56 KB of flash because the code uses no
  `try`/`catch`/`throw`. LTO (`-flto`) cannot be linked with this Arduino core.
- **Benchmark:** `python3 tools/dns_bench.py <device-ip> --count 2000 --workers 4` measures
  throughput and latency for blocked queries (`--cached` and `--allowed` for the other
  paths). The per-client rate limit (`RATE_QPS`, `RATE_BURST`) drops queries above it; raise
  the values via `build_flags` for a measurement. The script generates real load, use it only
  against your own device.

## Pitfalls (learned the hard way)

- **PlatformIO needs Python 3.10–3.14.** With a newer system Python (e.g. 3.15 from
  Homebrew) `pio run` aborts with "Python version must be ..."; use the venv of the
  PlatformIO extension (`~/.platformio/penv/bin/pio`) or a supported Python.
- DNS clients append an **EDNS OPT** record; a blocked answer may only contain
  question + answer (ANCOUNT=1, NSCOUNT=ARCOUNT=0), otherwise it is malformed.
