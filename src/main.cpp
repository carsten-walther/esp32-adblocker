// Adblocker Shield — DNS sinkhole + web dashboard for the ESP32 (no PSRAM).
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// Dashboard at http://adblocker.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <WiFiClientSecure.h>  // https fetch
#include <ArduinoOTA.h>        // network firmware flashing (pio run over wifi)
#include <DNSServer.h>         // captive-portal catch-all DNS
#include <WiFi.h>
#include <WebServer.h>
#include <HTTPClient.h>        // remote blocklist fetch
#include <ESPmDNS.h>
#include <Update.h>            // firmware OTA
#include <Preferences.h>       // NVS store for provisioned WiFi creds
#include <esp_task_wdt.h>      // task watchdog
#include <esp_ota_ops.h>       // OTA rollback confirmation
#include "lwip/etharp.h"
#include "lwip/netif.h"
#include "blocklist_format.h"
#include "secrets.h"   // WIFI_SSID / WIFI_PASS — used only as a FALLBACK if no creds
                       // have been provisioned via the captive portal (copy secrets.example.h)

// ---- config ----
#ifndef BRAND_NAME
#define BRAND_NAME "Adblocker"   // product name; set via build_flags in platformio.ini
#endif
#include "oled.h"           // optional status display, compiled only with -DOLED_ENABLED
#ifndef UPSTREAM_IP
#define UPSTREAM_IP 9, 9, 9, 9                    // Quad9
#endif
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT 53
#endif
static const IPAddress UPSTREAM(UPSTREAM_IP);   // compile-time fallback
static IPAddress upstreamDns;          // runtime upstream, see upstreamApply()
static const uint16_t DNS_PORT = 53;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
// Blocklist file format v2 (format, validation and lookup live in blocklist_format.h).
// Overridable from build_flags (see platformio.ini).
#ifndef CACHE_SIZE
#define CACHE_SIZE 256       // must be power of 2
#endif
// Buckets with at most MAX_RANGE entries are read in one go and scanned; a larger bucket
// (only with a badly skewed list) is binary-searched in flash instead, so no hash is missed.
#ifndef MAX_RANGE
#define MAX_RANGE 256
#endif

// ---- globals ----
WiFiUDP dnsServer, upstreamCli;
WebServer web(80);
File blocklist;
uint32_t numHashes = 0, totalBlocked = 0, totalAllowed = 0;
uint8_t buf[1536];   // fits any non-fragmented UDP reply (EDNS answers can exceed 512)

// small direct-mapped cache in front of the flash lookup
static uint8_t cacheKey[CACHE_SIZE][HASH_BYTES];
static uint8_t cacheRes[CACHE_SIZE];
static uint8_t cacheValid[CACHE_SIZE];
static uint8_t rangeBuf[MAX_RANGE * bl::SUFFIX_BYTES];

#ifndef MAX_CLIENTS
#define MAX_CLIENTS 96
#endif
#ifndef MAX_CUSTOM
#define MAX_CUSTOM 200
#endif
// Upstream queries in flight at once (async forwarding) and the allowed-answer cache.
#ifndef MAX_PENDING
#define MAX_PENDING 16
#endif
#ifndef RESP_CACHE_ENTRIES
#define RESP_CACHE_ENTRIES 32
#endif
#ifndef RESP_CACHE_MAX_LEN
#define RESP_CACHE_MAX_LEN 512     // larger answers are simply not cached
#endif
#ifndef RESP_CACHE_MAX_TTL
#define RESP_CACHE_MAX_TTL 300     // seconds
#endif
static const uint32_t PENDING_TIMEOUT_MS = 3000;
// Per-client query rate limit (token bucket, tokens counted in 1/1000) and a cap on how many
// upstream queries one client may have in flight, so a single noisy client can't starve the rest.
#ifndef RATE_QPS
#define RATE_QPS 100                 // sustained queries per second per client
#endif
#ifndef RATE_BURST
#define RATE_BURST 300               // burst size in queries
#endif
static const int MAX_PENDING_PER_CLIENT = MAX_PENDING / 2;
// Query log: ring buffer in RAM only (never written to flash), off after every restart.
#ifndef LOG_ENTRIES
#define LOG_ENTRIES 256
#endif
#ifndef LOG_DOMAIN_LEN
#define LOG_DOMAIN_LEN 48            // longer domains are cut
#endif
// Activity LEDs (active high, with a series resistor to GND): red = blocked, green = allowed.
// Each query lights its LED for LED_PULSE_MS. A pin of -1 disables that LED.
#ifndef LED_BLOCKED_PIN
#define LED_BLOCKED_PIN 26
#endif
#ifndef LED_ALLOWED_PIN
#define LED_ALLOWED_PIN 25
#endif
#ifndef LED_PULSE_MS
#define LED_PULSE_MS 40
#endif
// Dashboard login throttle (per source IP): AUTH_MAX_FAILS wrong logins lock that IP out for AUTH_LOCK_MS.
static const uint8_t  AUTH_MAX_FAILS = 5;
static const uint32_t AUTH_LOCK_MS   = 60000;
// Supervision: the loop and DNS tasks must check in within WDT_TIMEOUT_MS or the chip reboots;
// no WiFi for WIFI_LOST_RESTART_MS also reboots (an OTA image must keep WiFi for OTA_CONFIRM_MS to be kept).
static const uint32_t WDT_TIMEOUT_MS = 30000, WIFI_LOST_RESTART_MS = 300000, OTA_CONFIRM_MS = 60000;
struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen; bool banned; uint32_t tokens, tokensMs; };
Dev clients[MAX_CLIENTS]; int numClients = 0;

String customDom[MAX_CUSTOM]; uint64_t customHash[MAX_CUSTOM]; int numCustom = 0;

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;

// remote blocklist auto-update
String updateUrl = "";              // URL of a prebuilt blocklist.bin (e.g. GitHub release asset)
uint32_t updateIntervalH = 24;      // hours between auto-fetches
uint32_t lastCheckMs = 0;
String updateStatus = "never";

// WiFi provisioning (captive portal)
Preferences prefs;
DNSServer   dnsPortal;
String      portalOpts;             // <option> list of scanned networks, built once at portal start

// blocking pause (Pi-hole-style "disable for a while")
bool     blockingOn = true;
uint32_t resumeAt   = 0;            // millis() to auto-resume; 0 = paused indefinitely / not paused

// ---------- concurrency ----------
// DNS runs in its own task (dnsTask) so a slow HTTP client can never stall it; the Arduino loop
// task serves the web UI, OTA and blocklist downloads. Everything both sides touch (client table,
// custom domains, blocklist handle/index/cache, resolver settings, pause state) is guarded by
// this recursive mutex. Hold it briefly: never across network I/O.
static SemaphoreHandle_t stateMtx;
struct Lock {
  Lock()  { xSemaphoreTakeRecursive(stateMtx, portMAX_DELAY); }
  ~Lock() { xSemaphoreGiveRecursive(stateMtx); }
};
static inline void wdtFeed() { esp_task_wdt_reset(); }   // no-op error for tasks not yet subscribed

// ---------- hashing / matching ----------
static uint64_t fnv40(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h & HASH_MASK;
}
static inline void packHash(uint64_t h, uint8_t* b) {
  for (int k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}

// Opens the live list and reads its header. A missing file or an old (5-byte, headerless)
// list leaves numHashes at 0, i.e. forwarding without blocking, until a v2 list is uploaded.
// The CRC is checked when a list is uploaded/fetched, not at every boot.
static bool blocklistBad = false;   // a list file exists but is not a readable v2 list (shown on the dashboard)
static void openBlocklist() {
  numHashes = 0; blocklistBad = false;
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  for (int i = 0; i < CACHE_SIZE; i++) cacheValid[i] = 0;
  if (!blocklist) return;
  uint8_t hd[bl::HEADER_BYTES]; uint32_t n = 0;
  if (blocklist.read(hd, sizeof(hd)) == sizeof(hd) && bl::headerOk(hd, blocklist.size(), n)) numHashes = n;
  else {
    blocklistBad = true;
    Serial.println("blocklist: not a v2 list (old 5-byte format?) - blocking is off until a new list is uploaded");
  }
}

// Reads at an absolute file offset, for bl::contains().
struct FlashReader {
  bool read(uint32_t ofs, uint8_t* dst, size_t n) { blocklist.seek(ofs); return blocklist.read(dst, n) == n; }
};
static bool inFlash(uint64_t h) {
  FlashReader rd;
  return bl::contains(rd, numHashes, h, rangeBuf, MAX_RANGE);
}

static bool inCustom(uint64_t h) { for (int i = 0; i < numCustom; i++) if (customHash[i] == h) return true; return false; }

// Only flash results are cached: the flash list only changes via reopenBlocklist(), which
// clears the cache. Custom domains change at runtime, so they're
// checked uncached (a short linear scan) to avoid serving stale answers.
static bool isBlockedHash(uint64_t h) {
  if (inCustom(h)) return true;
  uint32_t slot = h & (CACHE_SIZE - 1);
  if (cacheValid[slot]) {
    uint8_t want[HASH_BYTES]; packHash(h, want);
    bool same = true;
    for (int k = 0; k < HASH_BYTES; k++) if (cacheKey[slot][k] != want[k]) { same = false; break; }
    if (same) return cacheRes[slot] != 0;
  }
  bool res = inFlash(h);
  cacheValid[slot] = 1;
  cacheRes[slot] = res ? 1 : 0;
  packHash(h, cacheKey[slot]);
  return res;
}

static bool isBlocked(const char* domain) {
  const char* p = domain;
  while (p && *p) {
    uint64_t h = fnv40(p, strlen(p));
    if (isBlockedHash(h)) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return false;
}

// ---------- persistence ----------
static void loadCustom() {
  numCustom = 0; File f = LittleFS.open("/custom.txt", "r"); if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && l.indexOf('.') > 0) { customDom[numCustom] = l; customHash[numCustom] = fnv40(l.c_str(), l.length()); numCustom++; }
  }
  f.close();
}
static void saveCustom() { File f = LittleFS.open("/custom.txt", "w"); if (!f) return; for (int i = 0; i < numCustom; i++) f.println(customDom[i]); f.close(); }
static bool addCustom(String d) {
  d.trim(); d.toLowerCase(); if (d.startsWith("www.")) d = d.substring(4);
  if (!d.length() || d.indexOf('.') < 0 || numCustom >= MAX_CUSTOM) return false;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return false;
  customDom[numCustom] = d; customHash[numCustom] = fnv40(d.c_str(), d.length()); numCustom++; saveCustom(); return true;
}
static void removeCustom(String d) {
  d.toLowerCase();
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--; saveCustom(); return;
  }
}
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static void loadBanned() {
  numBanned = 0; File f = LittleFS.open("/banned.txt", "r"); if (!f) return;
  while (f.available() && numBanned < MAX_BAN) { String l = f.readStringUntil('\n'); l.trim(); IPAddress ip; if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip; }
  f.close();
}
static void saveBanned() {
  numBanned = 0;
  for (int i = 0; i < numClients && numBanned < MAX_BAN; i++) if (clients[i].banned) bannedIP[numBanned++] = clients[i].ip;
  File f = LittleFS.open("/banned.txt", "w"); if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}

// ---------- client table ----------
static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6);
  ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
}
static Dev* getClient(uint32_t ip) {
  for (int i = 0; i < numClients; i++) if (clients[i].ip == ip) { clients[i].lastSeen = millis(); return &clients[i]; }
  Dev* c = nullptr;
  if (numClients < MAX_CLIENTS) c = &clients[numClients++];
  else {                                               // table full: recycle the least recently seen, non-banned client
    uint32_t now = millis(), worst = 0;
    for (int i = 0; i < numClients; i++) {
      uint32_t age = now - clients[i].lastSeen;
      if (!clients[i].banned && (!c || age > worst)) { c = &clients[i]; worst = age; }
    }
    if (!c) return nullptr;
  }
  c->ip = ip; c->blocked = c->allowed = 0; c->lastSeen = c->tokensMs = millis(); c->tokens = RATE_BURST * 1000UL; c->banned = isBannedIP(ip);
  getMac(ip, c->mac); return c;
}
// Token bucket: refills RATE_QPS tokens per second up to RATE_BURST; a query costs one token.
static bool rateAllow(Dev& d, uint32_t now) {
  uint64_t t = (uint64_t)d.tokens + (uint64_t)(now - d.tokensMs) * RATE_QPS;
  d.tokensMs = now;
  if (t > RATE_BURST * 1000ULL) t = RATE_BURST * 1000ULL;
  if (t < 1000) { d.tokens = (uint32_t)t; return false; }
  d.tokens = (uint32_t)(t - 1000); return true;
}

// ---------- upstream resolver ----------
// Allowed lookups are forwarded to one of:
//   built-in (default) - the compile-time UPSTREAM_IP (Quad9). Independent of the LAN, which
//                        matters because this box is often the BACKUP for a Pi-hole/AdGuard
//                        that the router hands out over DHCP; forwarding there would fail
//                        exactly when the backup is needed.
//   router             - the DNS the router hands out over DHCP (else the gateway), opt-in.
//   custom             - an address set on the dashboard.
// Persisted in /upstream.cfg ("router" or an IPv4 address; absent = built-in).
enum UpstreamMode { UP_BUILTIN, UP_ROUTER, UP_CUSTOM };
static UpstreamMode upstreamMode = UP_BUILTIN;
static IPAddress    upstreamSaved;               // the custom address, when UP_CUSTOM
static const char*  upstreamSource = "built-in";
static IPAddress    upstream2;                   // optional failover resolver (0.0.0.0 = none), /upstream2.cfg
static uint32_t     upFails = 0;                 // failovers in a row; >= 3 -> new queries race both resolvers
// Counters shown on the dashboard (tune MAX_PENDING / RESP_CACHE_ENTRIES with them).
static uint32_t statCacheHit = 0, statTimeout = 0, statFailover = 0, statTableFull = 0, statForeign = 0, statRateLimited = 0;
// 0.0.0.0 and 255.255.255.255 parse as valid IPv4 but would silently stop all forwarding.
static bool usableResolver(const IPAddress& ip) { return (uint32_t)ip != 0 && (uint32_t)ip != 0xFFFFFFFF; }
static void upstreamApply() {
  const IPAddress self = WiFi.localIP();
  if (upstreamMode == UP_CUSTOM) { upstreamDns = upstreamSaved; upstreamSource = "custom"; return; }
  if (upstreamMode == UP_ROUTER) {
    const IPAddress dhcp = WiFi.dnsIP(), gw = WiFi.gatewayIP();
    if ((uint32_t)dhcp != 0 && dhcp != self) { upstreamDns = dhcp; upstreamSource = "router (dhcp)"; return; }
    if ((uint32_t)gw != 0 && gw != self)     { upstreamDns = gw;   upstreamSource = "router (gateway)"; return; }
  }
  upstreamDns = UPSTREAM; upstreamSource = "built-in";
}
static void upstreamLoad() {
  upstreamMode = UP_BUILTIN;
  File f = LittleFS.open("/upstream.cfg", "r");
  if (f) {
    String l = f.readStringUntil('\n'); l.trim(); f.close();
    IPAddress ip;
    if (l == "router") upstreamMode = UP_ROUTER;
    else if (l.length() && ip.fromString(l) && usableResolver(ip)) { upstreamSaved = ip; upstreamMode = UP_CUSTOM; }
  }
  upstreamApply();
}
static void upstreamSave() {
  if (upstreamMode == UP_BUILTIN) { LittleFS.remove("/upstream.cfg"); return; }
  File f = LittleFS.open("/upstream.cfg", "w"); if (!f) return;
  f.println(upstreamMode == UP_ROUTER ? String("router") : upstreamSaved.toString()); f.close();
}

static void upstream2Load() {
  upstream2 = IPAddress((uint32_t)0);
  File f = LittleFS.open("/upstream2.cfg", "r"); if (!f) return;
  String l = f.readStringUntil('\n'); l.trim(); f.close();
  IPAddress ip; if (l.length() && ip.fromString(l) && usableResolver(ip)) upstream2 = ip;
}
static void upstream2Save() {
  if (!(uint32_t)upstream2) { LittleFS.remove("/upstream2.cfg"); return; }
  File f = LittleFS.open("/upstream2.cfg", "w"); if (!f) return;
  f.println(upstream2.toString()); f.close();
}
static bool haveUp2() { return (uint32_t)upstream2 != 0 && upstream2 != upstreamDns; }
// Only LAN-side clients are served (RFC 1918, link-local, loopback, CGNAT/Tailscale 100.64/10). Without
// this, a port-forward of :53 from the WAN would turn the box into an open resolver.
static bool privateClient(const IPAddress& ip) {
  const uint8_t a = ip[0], b = ip[1];
  return a == 10 || a == 127 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168) ||
         (a == 169 && b == 254) || (a == 100 && b >= 64 && b < 128);
}

// ---------- query log ----------
// The last LOG_ENTRIES queries (domain, client IP, result) for the dashboard's Log tab. Switched on
// and off from the dashboard; switching off frees the buffer, clearing wipes it. The buffer lives on
// the heap only while logging is on: the classic ESP32's static DRAM segment has no room for 15 KB.
// Entry k lives at logBuf[k % LOG_ENTRIES]; logSeq counts entries ever written, logBase marks the
// last clear.
enum { LOG_ALLOWED = 0, LOG_BLOCKED = 1, LOG_CACHED = 2, LOG_BANNED = 3, LOG_LIMITED = 4 };
struct LogEntry { uint32_t ms, ip; uint8_t status; char dom[LOG_DOMAIN_LEN]; };
static LogEntry* logBuf = nullptr;
static bool     logOn = false;
static uint32_t logSeq = 0, logBase = 0;
static void logClear() { logBase = logSeq; if (logBuf) memset(logBuf, 0, LOG_ENTRIES * sizeof(LogEntry)); }
// First entry number still available at or after `since`.
static uint32_t logFirst(uint32_t since) {
  uint32_t lo = logBase;
  if (logSeq > LOG_ENTRIES && logSeq - LOG_ENTRIES > lo) lo = logSeq - LOG_ENTRIES;
  return since > lo ? since : lo;
}
// Called with the state lock held. Domains come straight off the wire, so anything that is not
// printable ASCII becomes '?' (keeps the JSON valid and the dashboard safe).
static void logQuery(const IPAddress& ip, size_t dl, const char* domain, uint8_t status) {
  if (!logOn || !logBuf || !dl) return;
  LogEntry& e = logBuf[logSeq % LOG_ENTRIES];
  e.ms = millis(); e.ip = (uint32_t)ip; e.status = status;
  size_t i = 0;
  for (; i < sizeof(e.dom) - 1 && domain[i]; i++) { uint8_t ch = domain[i]; e.dom[i] = (ch > 0x20 && ch < 0x7F) ? ch : '?'; }
  e.dom[i] = 0;
  logSeq++;
}

// ---------- DNS ----------
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0; int i = 12; size_t o = 0;
  while (i < len) { uint8_t l = pkt[i++]; if (l == 0) break; if (l & 0xC0) return 0;
    if (o + l + 1 >= 250 || i + l > len) return 0; if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]); }
  out[o] = 0; if (i + 4 > len) return 0; *qtype = (pkt[i] << 8) | pkt[i + 1]; *qend = i + 4;
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}
static int buildBlocked(int qend, uint16_t qtype) {
  buf[2] = 0x81; buf[3] = 0x80; buf[6] = 0; buf[7] = (qtype == 1) ? 1 : 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  if (qtype != 1) return qend;
  const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, 0,0,0,0};
  memcpy(buf + qend, ans, sizeof(ans)); return qend + sizeof(ans);
}
// ---- DNS response cache (allowed lookups) ----
// Keyed by a 64-bit hash of the lowercased question section (+ whether the query carries EDNS).
// Cached: NOERROR answers with at least one record, plus NODATA/NXDOMAIN that carry an SOA
// (negative TTL). Entries live for the smallest relevant TTL (capped at RESP_CACHE_MAX_TTL) and
// are served with TTLs reduced by their age.
struct RespEntry { uint64_t key; uint32_t storedMs, ttl; uint16_t len; uint8_t data[RESP_CACHE_MAX_LEN]; };
static RespEntry respCache[RESP_CACHE_ENTRIES];
static void respCacheFlush() {
  for (int i = 0; i < RESP_CACHE_ENTRIES; i++) respCache[i].len = 0;
}
static uint64_t questionKey(const uint8_t* qs, int ql, bool edns) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (int i = 0; i < ql; i++) { uint8_t c = qs[i]; if (c >= 'A' && c <= 'Z') c += 32; h ^= c; h *= 0x100000001b3ULL; }
  h ^= edns ? 0x9e : 0x01; h *= 0x100000001b3ULL;
  return h;
}
// Offset just behind the (possibly compressed) name at i, or -1 if malformed.
static int skipName(const uint8_t* p, int i, int len) {
  while (i < len) {
    uint8_t l = p[i];
    if (l == 0) return i + 1;
    if ((l & 0xC0) == 0xC0) return (i + 2 <= len) ? i + 2 : -1;
    if (l & 0xC0) return -1;
    i += l + 1;
  }
  return -1;
}
// Walks all answer/authority/additional records (the EDNS OPT pseudo-record is skipped, its
// "TTL" field holds flags). sub == 0: report the smallest TTL via *minTtl. sub > 0: lower
// every TTL by sub seconds in place (never below 1).
static bool walkTtls(uint8_t* p, int len, uint32_t* minTtl, uint32_t sub) {
  if (len < 12) return false;
  int qd = (p[4] << 8) | p[5];
  int rrs = ((p[6] << 8) | p[7]) + ((p[8] << 8) | p[9]) + ((p[10] << 8) | p[11]);
  int i = 12;
  for (int k = 0; k < qd; k++) { i = skipName(p, i, len); if (i < 0 || i + 4 > len) return false; i += 4; }
  uint32_t mn = 0xFFFFFFFFUL;
  for (int k = 0; k < rrs; k++) {
    i = skipName(p, i, len); if (i < 0 || i + 10 > len) return false;
    uint16_t type = (p[i] << 8) | p[i + 1];
    uint16_t rdl  = (p[i + 8] << 8) | p[i + 9];
    if (type != 41) {
      uint32_t ttl = ((uint32_t)p[i + 4] << 24) | ((uint32_t)p[i + 5] << 16) | ((uint32_t)p[i + 6] << 8) | p[i + 7];
      if (sub) {
        ttl = ttl > sub ? ttl - sub : 1;
        p[i + 4] = ttl >> 24; p[i + 5] = ttl >> 16; p[i + 6] = ttl >> 8; p[i + 7] = ttl;
      }
      if (ttl < mn) mn = ttl;
    }
    i += 10 + rdl; if (i > len) return false;
  }
  if (minTtl) *minTtl = mn;
  return true;
}
static uint32_t rd32(const uint8_t* b) { return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3]; }
// Negative-answer TTL (RFC 2308): min(SOA record TTL, SOA MINIMUM) of the first SOA in the authority section.
static bool soaTtl(const uint8_t* p, int len, uint32_t* out) {
  if (len < 12) return false;
  int qd = (p[4] << 8) | p[5], an = (p[6] << 8) | p[7], ns = (p[8] << 8) | p[9];
  int i = 12;
  for (int k = 0; k < qd; k++) { i = skipName(p, i, len); if (i < 0 || i + 4 > len) return false; i += 4; }
  for (int k = 0; k < an + ns; k++) {
    i = skipName(p, i, len); if (i < 0 || i + 10 > len) return false;
    uint16_t type = (p[i] << 8) | p[i + 1], rdl = (p[i + 8] << 8) | p[i + 9];
    if (i + 10 + rdl > len) return false;
    if (k >= an && type == 6) {
      if (rdl < 22) return false;
      uint32_t ttl = rd32(p + i + 4), minimum = rd32(p + i + 10 + rdl - 4);
      *out = ttl < minimum ? ttl : minimum; return true;
    }
    i += 10 + rdl;
  }
  return false;
}
static void respCacheStore(uint64_t key, uint8_t* pkt, int len) {
  if (!key || len < 12 || len > RESP_CACHE_MAX_LEN) return;
  if (!(pkt[2] & 0x80) || (pkt[2] & 0x02)) return;                       // not a response / truncated
  const uint8_t rcode = pkt[3] & 0x0F; const bool answers = ((pkt[6] << 8) | pkt[7]) != 0;
  uint32_t ttl;
  if (rcode == 0 && answers) { if (!walkTtls(pkt, len, &ttl, 0)) return; }
  else if (rcode == 0 || rcode == 3) { if (!soaTtl(pkt, len, &ttl) || !walkTtls(pkt, len, nullptr, 0)) return; }   // NODATA / NXDOMAIN: only with an SOA
  else return;
  if (ttl == 0) return;
  if (ttl > RESP_CACHE_MAX_TTL) ttl = RESP_CACHE_MAX_TTL;
  RespEntry& e = respCache[key % RESP_CACHE_ENTRIES];
  memcpy(e.data, pkt, len);
  e.key = key; e.storedMs = millis(); e.ttl = ttl; e.len = len;
}
// Copies a fresh entry into out (TTLs aged) and returns its length, or 0 on a miss.
static int respCacheGet(uint64_t key, uint8_t* out, int minLen) {
  if (!key) return 0;
  RespEntry& e = respCache[key % RESP_CACHE_ENTRIES];
  if (!e.len || e.key != key || e.len < minLen) return 0;
  uint32_t age = (millis() - e.storedMs) / 1000;
  if (age >= e.ttl) { e.len = 0; return 0; }
  memcpy(out, e.data, e.len);
  if (age) walkTtls(out, e.len, nullptr, age);
  return e.len;
}

// ---- async upstream forwarding ----
// Allowed lookups are sent upstream and parked in a small table; replies are matched back in
// pollUpstream() instead of blocking the loop while we wait. A reply is only accepted if its
// random txid, question section and source address/port match a pending query (issue #10:
// a late reply must never reach the wrong client). The client's own txid is restored.
struct Pending { uint32_t t0, cip; uint16_t cport, wid, cid, ql; uint64_t ckey; uint8_t q[260]; bool used, second; };
static const uint32_t FAILOVER_MS = 800;   // no reply by then -> also ask the secondary resolver
static Pending pend[MAX_PENDING];
static uint16_t rand16() {
  return (uint16_t)esp_random();
}
static void sendUpstream(const IPAddress& to, const uint8_t* pkt, int len) {
  upstreamCli.beginPacket(to, UPSTREAM_PORT); upstreamCli.write(pkt, len); upstreamCli.endPacket();
}
// Expire unanswered queries and, after FAILOVER_MS, re-ask them at the secondary resolver
// (rebuilt as a plain RD query from the stored question: the secondary needs no EDNS).
static void sweepPending() {
  const uint32_t now = millis();
  for (int i = 0; i < MAX_PENDING; i++) {
    Pending& p = pend[i];
    if (!p.used) continue;
    const uint32_t age = now - p.t0;
    if (age >= PENDING_TIMEOUT_MS) { p.used = false; statTimeout++; }
    else if (!p.second && p.ql && age >= FAILOVER_MS && haveUp2()) {
      uint8_t pk[12 + 260]; memset(pk, 0, 12);
      pk[0] = p.wid >> 8; pk[1] = p.wid & 0xFF; pk[2] = 0x01; pk[5] = 1;
      memcpy(pk + 12, p.q, p.ql);
      sendUpstream(upstream2, pk, 12 + p.ql);
      p.second = true; statFailover++; if (upFails < 1000) upFails++;
    }
  }
}
static bool forwardAsync(IPAddress cip, uint16_t cport, int qlen, int qend, uint64_t ckey) {
  int mine = 0;
  for (int i = 0; i < MAX_PENDING; i++) if (pend[i].used && pend[i].cip == (uint32_t)cip) mine++;
  if (mine >= MAX_PENDING_PER_CLIENT) { statRateLimited++; return false; }   // one client may not hog the table
  uint32_t now = millis();
  int slot = -1, oldest = 0; uint32_t oldestAge = 0;
  for (int i = 0; i < MAX_PENDING; i++) {
    uint32_t age = now - pend[i].t0;
    if (!pend[i].used) { if (slot < 0) slot = i; }
    else if (age >= oldestAge) { oldestAge = age; oldest = i; }
  }
  if (slot < 0) { slot = oldest; statTableFull++; }       // table full: the oldest query loses (client retries)
  uint16_t wid; bool clash;
  do {
    wid = rand16(); clash = false;
    for (int i = 0; i < MAX_PENDING; i++) if (i != slot && pend[i].used && pend[i].wid == wid) clash = true;
  } while (clash);
  Pending& p = pend[slot];
  int ql = qend - 12;
  const bool haveQ = ql > 0 && ql <= (int)sizeof(p.q) && qend <= qlen;
  p.used = true; p.second = false; p.t0 = now; p.cip = (uint32_t)cip; p.cport = cport; p.wid = wid;
  p.cid = (buf[0] << 8) | buf[1]; p.ckey = ckey; p.ql = haveQ ? ql : 0;
  if (haveQ) memcpy(p.q, buf + 12, ql);
  buf[0] = wid >> 8; buf[1] = wid & 0xFF;
  sendUpstream(upstreamDns, buf, qlen);
  if (haveUp2() && upFails >= 3) { sendUpstream(upstream2, buf, qlen); p.second = true; }   // primary looks down: race both
  return true;
}
// Relay upstream replies to the clients that asked (capped per call, so web/OTA still get a turn).
static bool pollUpstream() {
  bool did = false;
  sweepPending();
  for (int budget = 0; budget < 16; budget++) {
    int sz = upstreamCli.parsePacket(); if (sz <= 0) break;
    did = true;
    const IPAddress rip = upstreamCli.remoteIP(); const uint16_t rport = upstreamCli.remotePort();
    const bool fromPrimary = rip == upstreamDns && rport == UPSTREAM_PORT;
    const bool fromUp = fromPrimary || (haveUp2() && rip == upstream2 && rport == UPSTREAM_PORT);
    int n = upstreamCli.read(buf, sizeof(buf));
    upstreamCli.flush();                                 // oversized datagram can't strand rx_buffer
    if (!fromUp || n < 12 || sz > (int)sizeof(buf)) continue;
    const uint16_t wid = (buf[0] << 8) | buf[1];
    for (int i = 0; i < MAX_PENDING; i++) {
      Pending& p = pend[i];
      if (!p.used || p.wid != wid) continue;
      if (p.ql && (n < 12 + p.ql || memcmp(buf + 12, p.q, p.ql) != 0)) break;
      if (fromPrimary) upFails = 0;
      respCacheStore(p.ckey, buf, n);
      buf[0] = p.cid >> 8; buf[1] = p.cid & 0xFF;
      dnsServer.beginPacket(IPAddress(p.cip), p.cport); dnsServer.write(buf, n); dnsServer.endPacket();
      p.used = false;
      break;
    }
  }
  return did;
}
// Touched only by the DNS task. offAt is the millis() at which the LED goes dark, 0 = dark.
static uint32_t ledBlockedOff = 0, ledAllowedOff = 0;
static void ledPulse(int pin, uint32_t& offAt) {
  if (pin < 0) return;
  digitalWrite(pin, HIGH);
  offAt = (millis() + LED_PULSE_MS) | 1;               // |1: never 0, which means "dark"
}
static void ledService(int pin, uint32_t& offAt, uint32_t now) {
  if (offAt && (int32_t)(now - offAt) >= 0) { digitalWrite(pin, LOW); offAt = 0; }
}
static void ledTick() {
  const uint32_t now = millis();
  if (LED_BLOCKED_PIN >= 0) ledService(LED_BLOCKED_PIN, ledBlockedOff, now);
  if (LED_ALLOWED_PIN >= 0) ledService(LED_ALLOWED_PIN, ledAllowedOff, now);
}
// Drain upstream replies and a whole RX burst of client queries per call (capped, so web/OTA
// still get a turn). Returns true if any packet was handled this call.
static bool handleDns() {
  bool did = pollUpstream();
  for (int budget = 0; budget < 16; budget++) {
    int sz = dnsServer.parsePacket(); if (sz <= 0) break;
    did = true;
    IPAddress cip = dnsServer.remoteIP(); uint16_t cport = dnsServer.remotePort();
    int qlen = dnsServer.read(buf, sizeof(buf)); if (qlen < 13) continue;
    if (!privateClient(cip)) { statForeign++; continue; }
    char domain[256]; uint16_t qtype = 0; int qend = qlen;
    size_t dl = parseQuery(buf, qlen, domain, &qtype, &qend);
    Dev* c = getClient((uint32_t)cip);
    if (c && !rateAllow(*c, millis())) { statRateLimited++; logQuery(cip, dl, domain, LOG_LIMITED); continue; }
    bool ban = c && c->banned;
    bool blocked = ban || (blockingOn && dl && numHashes && isBlocked(domain));
    int rlen = 0;
    if (blocked) { rlen = buildBlocked(qend, qtype); totalBlocked++; ledPulse(LED_BLOCKED_PIN, ledBlockedOff); if (c) c->blocked++; logQuery(cip, dl, domain, ban ? LOG_BANNED : LOG_BLOCKED); }
    else {
      const int ql = qend - 12;
      const uint64_t ckey = (dl && ql > 0 && ql <= 260) ? questionKey(buf + 12, ql, (buf[10] | buf[11]) != 0) : 0;
      if (ckey) {                                        // answer from the response cache if possible
        uint8_t q[260]; memcpy(q, buf + 12, ql);
        const uint8_t id0 = buf[0], id1 = buf[1];
        int n = respCacheGet(ckey, buf, 12 + ql);
        if (n > 0) { memcpy(buf + 12, q, ql); buf[0] = id0; buf[1] = id1; rlen = n; statCacheHit++; }   // keep the client's question casing
      }
      uint8_t st = rlen ? LOG_CACHED : LOG_ALLOWED;
      if (!rlen && !forwardAsync(cip, cport, qlen, qend, ckey)) st = LOG_LIMITED;   // dropped: not counted as allowed
      if (st != LOG_LIMITED) { totalAllowed++; ledPulse(LED_ALLOWED_PIN, ledAllowedOff); if (c) c->allowed++; }
      logQuery(cip, dl, domain, st);
    }
    if (rlen > 0) { dnsServer.beginPacket(cip, cport); dnsServer.write(buf, rlen); dnsServer.endPacket(); }
  }
  return did;
}

// ---------- web ----------
static String macStr(const uint8_t* m) { char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]); return String(s); }
static String jesc(const String& s) { String o; for (char ch : s) { if (ch == '"' || ch == '\\') o += '\\'; o += ch; } return o; }
// HTML text/attribute escaping for the setup portal. jesc() covers JSON (stats
// endpoint); the portal builds HTML, and its inputs — a scanned SSID, the
// submitted WiFi name — are attacker-controllable during provisioning (the
// portal AP is open, and a nearby attacker can also broadcast an SSID of their
// choosing). Without escaping both, a crafted SSID/name is reflected script
// into the setup page, the same class as the dashboard XSS fixed earlier.
static String htmlEscape(const String& s) {
  String o; o.reserve(s.length());
  for (char ch : s) {
    switch (ch) {
      case '&':  o += "&amp;";  break;
      case '<':  o += "&lt;";   break;
      case '>':  o += "&gt;";   break;
      case '"':  o += "&quot;"; break;
      case '\'': o += "&#39;";  break;
      default:   o += ch;
    }
  }
  return o;
}

// ---------- dashboard ----------
// Sources live in src/web/ and are embedded by board_build.embed_txtfiles (platformio.ini); the
// files are NUL-terminated and stay in flash. index.html holds %BRAND%, %STYLE% and %SCRIPT%
// placeholders, which are filled in while streaming, so the browser still gets a single document.
extern const char dashHtml[] asm("_binary_src_web_index_html_start");
extern const char dashCss[]  asm("_binary_src_web_style_css_start");
extern const char dashJs[]   asm("_binary_src_web_app_js_start");
static void sendPart(const char* p, size_t n) { if (n) web.sendContent(p, n); }   // an empty chunk would end the response
static void sendDashboard() {
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "text/html", "");
  const char* p = dashHtml;
  while (*p) {
    const char* t = strchr(p, '%');
    if (!t) { sendPart(p, strlen(p)); break; }
    sendPart(p, t - p);
    if (!strncmp(t, "%BRAND%", 7))       { sendPart(BRAND_NAME, strlen(BRAND_NAME)); p = t + 7; }
    else if (!strncmp(t, "%STYLE%", 7))  { sendPart(dashCss, strlen(dashCss));       p = t + 7; }
    else if (!strncmp(t, "%SCRIPT%", 8)) { sendPart(dashJs, strlen(dashJs));         p = t + 8; }
    else                                 { sendPart(t, 1);                           p = t + 1; }   // a plain '%'
  }
  web.sendContent("");                                 // terminate the chunked response
}

// ---------- login throttle ----------
// Wrong dashboard logins are counted per source IP; AUTH_MAX_FAILS in a row lock that IP out for
// AUTH_LOCK_MS (HTTP 429). Only the web task touches this table.
struct AuthSlot { uint32_t ip, until; uint8_t fails; };
static AuthSlot authTab[8]; static uint8_t authNext = 0;
static bool authLocked(const AuthSlot& a, uint32_t now) { return a.until && (int32_t)(now - a.until) < 0; }
static void authFailed(AuthSlot& a, uint32_t now) {
  if (++a.fails >= AUTH_MAX_FAILS) { a.fails = 0; a.until = (now + AUTH_LOCK_MS) | 1; }
}
static AuthSlot& authSlot(uint32_t ip) {
  for (auto& a : authTab) if (a.ip == ip) return a;
  AuthSlot& a = authTab[authNext++ % 8]; a.ip = ip; a.until = 0; a.fails = 0; return a;
}
static bool basicAuth() {
  AuthSlot& a = authSlot((uint32_t)web.client().remoteIP());
  const uint32_t now = millis();
  if (authLocked(a, now)) return false;
  if (web.authenticate(WEB_USER, WEB_PASS)) { a.fails = 0; return true; }
  if (web.hasHeader("Authorization")) authFailed(a, now);   // no header = the browser's first try, not a failed login
  return false;
}
static void denyBasic() {
  if (authLocked(authSlot((uint32_t)web.client().remoteIP()), millis())) web.send(429, "text/plain", "too many failed logins - wait a minute");
  else web.requestAuthentication();
}

// 64-bit uptime: millis() wraps after 49.7 days. Called from loop() so no wrap is ever missed.
static uint64_t uptimeMs() { static uint32_t last = 0; static uint64_t acc = 0; uint32_t n = millis(); acc += n - last; last = n; return acc; }
static void handleStats() {
  // Client IPs/MACs are personal data: no anonymous reads (Basic Auth is enough, a GET read needs no CSRF header).
  if (!basicAuth()) { denyBasic(); return; }
  uint64_t up = uptimeMs() / 1000;
  char ut[24]; snprintf(ut, sizeof(ut), "%lud %luh %lum", (unsigned long)(up/86400), (unsigned long)((up%86400)/3600), (unsigned long)((up%3600)/60));
  String j = "{\"ip\":\"" + WiFi.localIP().toString() + "\",\"blocked\":" + totalBlocked + ",\"allowed\":" + totalAllowed +
             ",\"domains\":" + numHashes + ",\"rssi\":" + WiFi.RSSI() + ",\"temp\":" + String(temperatureRead(), 1) +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"uptime\":\"" + ut + "\"" +
             ",\"dns\":\"" + upstreamDns.toString() + "\",\"dnsSource\":\"" + upstreamSource + "\"" +
             ",\"dns2\":\"" + ((uint32_t)upstream2 ? upstream2.toString() : String("")) + "\"" +
             ",\"cachehit\":" + statCacheHit + ",\"uptimeout\":" + statTimeout + ",\"failover\":" + statFailover +
             ",\"tablefull\":" + statTableFull + ",\"foreign\":" + statForeign + ",\"ratelimited\":" + statRateLimited + ",\"logon\":" + (logOn ? "true" : "false") +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH + ",\"upstat\":\"" + jesc(updateStatus) + "\"" +
             ",\"blocking\":" + (blockingOn ? "true" : "false") + ",\"blbad\":" + (blocklistBad ? "true" : "false") +
             ",\"resumeIn\":" + (uint32_t)(!blockingOn && resumeAt ? (resumeAt - millis()) / 1000 : 0) +
             ",\"defcreds\":" + ((strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0) ? "true" : "false") +
             ",\"clients\":[";
  // Streamed in ~1 KB chunks: one big String (up to ~10 KB with a full client table) fragments the heap.
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/json", "");
  for (int i = 0; ; i++) {                             // lock per entry: a slow HTTP client must never stall DNS
    { Lock l; if (i >= numClients) break; Dev& c = clients[i]; IPAddress ip(c.ip);
      j += (i ? "," : ""); j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(c.mac) + "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed + ",\"banned\":" + (c.banned ? "true" : "false") + "}"; }
    if (j.length() > 1000) { web.sendContent(j); j = ""; }
  }
  j += "],\"custom\":[";
  for (int i = 0; i < numCustom; i++) { j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\""; if (j.length() > 1000) { web.sendContent(j); j = ""; } }
  j += "]}";
  web.sendContent(j);
  web.sendContent("");                                 // terminate the chunked response
}
// /log.json?since=N -> entries N.. (oldest first) as [number, seconds ago, client IP, domain, result].
// Needs the dashboard login: it lists which client asked for what.
static void handleLog() {
  if (!basicAuth()) { denyBasic(); return; }
  const uint32_t since = (uint32_t)web.arg("since").toInt();
  uint32_t first, end; bool on;
  { Lock l; on = logOn; end = logSeq; first = logFirst(since); }
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/json", "");
  String j = String("{\"on\":") + (on ? "true" : "false") + ",\"seq\":" + end + ",\"e\":[";
  bool firstOut = true;
  for (uint32_t k = first; k < end; k++) {
    LogEntry e; bool ok;
    { Lock l; ok = logBuf && k >= logBase && logSeq - k <= LOG_ENTRIES; if (ok) e = logBuf[k % LOG_ENTRIES]; }   // skip entries overwritten/cleared meanwhile
    if (!ok) continue;
    j += (firstOut ? "" : ","); firstOut = false;
    j += "[" + String(k) + "," + String((uint32_t)((millis() - e.ms) / 1000)) + ",\"" + IPAddress(e.ip).toString() + "\",\"" + jesc(e.dom) + "\"," + e.status + "]";
    if (j.length() > 1000) { web.sendContent(j); j = ""; }
  }
  j += "]}";
  web.sendContent(j);
  web.sendContent("");
}
// Upstream shipped every state-changing/OTA endpoint with zero authentication —
// anyone on the LAN could reflash firmware or rewrite the blocklist. Gate them.
//
// Basic Auth alone isn't enough here: these are GET endpoints with side effects,
// and browsers auto-attach cached Basic Auth credentials to *any* request to an
// already-authenticated origin — including one triggered by a completely
// unrelated page the victim's browser visits later (e.g. <img src="http://
// adblocker.local/forgetwifi">). That's CSRF, and it defeats the LAN-attacker
// threat model entirely: the attacker doesn't need network access, just to get
// the victim's browser to fire one request. A custom header can't be attached
// by a plain <img>/<form> CSRF vector (only same-origin fetch() can set it, and
// that's exactly what the dashboard's own JS does), so requiring one blocks the
// drive-by case without needing TLS, cookies, or a token endpoint.
static const char* CSRF_HEADER = "X-Requested-With";
static const char* CSRF_VALUE  = "adblocker";
// With the public placeholder WEB_PASS every write/OTA endpoint stays locked: anyone who read
// the repo's example file would otherwise be able to log in.
static bool webCredsDefault() { return strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0; }
static bool authOk() { return web.header(CSRF_HEADER) == CSRF_VALUE && !webCredsDefault() && basicAuth(); }
static void denyAuth() {
  if (webCredsDefault()) web.send(403, "text/plain", "locked: WEB_PASS in secrets.h is still the placeholder - set a real value and reflash");
  else denyBasic();
}
static bool requireAuth() {
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, "text/plain", "missing CSRF header"); return false; }
  if (!webCredsDefault() && basicAuth()) return true;
  denyAuth();
  return false;
}
static void handleBan() {
  if (!requireAuth()) return;
  Lock l;
  IPAddress ip; if (ip.fromString(web.arg("ip"))) { Dev* c = getClient((uint32_t)ip); if (c) { c->banned = !c->banned; saveBanned(); } }
  web.send(200, "text/plain", "ok");
}

// ---------- blocklist swap (shared by upload + remote fetch) ----------
// A new list is written to /blocklist.new and only replaces the live list after it
// validates. If the filesystem has room for both, the live list stays in use the whole
// time (and survives a bad/truncated download). Only when space is short is the live
// list freed first; then a rejected download leaves the device fail-open (forwarding,
// no blocking) until the next good update.
static void reopenBlocklist() {
  Lock l;
  openBlocklist();
}
static size_t fsFree() {
  return LittleFS.totalBytes() - LittleFS.usedBytes();
}
static bool swapKeptLive = false;                    // live list still open during this swap?
static void beginBlocklistSwap(size_t expected) {    // expected = incoming size, 0 if unknown
  Lock l;
  LittleFS.remove("/blocklist.new");
  if (!expected && blocklist) expected = blocklist.size();   // unknown: assume similar size
  swapKeptLive = expected && fsFree() > expected + 16384;     // 16 KB littlefs slack
  if (!swapKeptLive) {                               // no room for both: free the old list
    if (blocklist) blocklist.close();
    numHashes = 0;
    LittleFS.remove(BLOCKLIST_PATH);
  }
  Serial.printf("[swap] incoming ~%u B, free %u B -> %s\n", (unsigned)expected, (unsigned)fsFree(),
                swapKeptLive ? "keeping live list during update" : "freed live list first");
}
// Valid = v2 header, exact size for the announced entry count, complete (if the size was
// announced), a sane bucket table (starts at 0, never decreases, ends at the count) and a
// matching CRC32 over table + entries. The magic/version check rejects HTML error pages,
// other forks' formats and old 5-byte lists. Order within a bucket is covered by the CRC
// only, since tools/build_blocklist.py is the sole producer.
static bool validBlocklistFile(const char* path, size_t expectSize, String& why) {
  File f = LittleFS.open(path, "r");
  if (!f) { why = "missing"; return false; }
  size_t sz = f.size();
  if (expectSize && sz != expectSize) { f.close(); why = "truncated (" + String((unsigned)sz) + "/" + String((unsigned)expectSize) + " B)"; return false; }
  uint8_t hd[bl::HEADER_BYTES]; uint32_t n = 0;
  if (f.read(hd, sizeof(hd)) != sizeof(hd) || !bl::headerOk(hd, sz, n)) {
    f.close(); why = "not a v2 blocklist (header or size mismatch; old 5-byte list?)"; return false;
  }
  bl::Check chk(n);
  uint8_t b[300];
  while (f.available()) {
    int len = f.read(b, sizeof(b)); if (len <= 0) break;
    wdtFeed();
    if (!chk.feed(b, len)) { f.close(); why = "corrupt bucket table (entry " + String((unsigned)chk.entry) + ")"; return false; }
  }
  f.close();
  if (const char* r = chk.finish(sz, bl::le32(hd + 12))) { why = String(r) + " (" + String((unsigned)chk.total) + " B read)"; return false; }
  return true;
}
static bool commitNewBlocklist(size_t expectSize, String& why) {   // /blocklist.new -> live
  bool ok = validBlocklistFile("/blocklist.new", expectSize, why);   // slow, runs without the lock
  Lock l;
  if (ok) {
    if (blocklist) blocklist.close();
    LittleFS.remove(BLOCKLIST_PATH);
    LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
  } else {
    LittleFS.remove("/blocklist.new");
    Serial.printf("[swap] rejected: %s%s\n", why.c_str(), swapKeptLive ? " (kept current list)" : "");
    if (swapKeptLive) return false;                  // live list never left; nothing to reopen
  }
  reopenBlocklist();
  return ok;
}

// ---------- OTA blocklist update (browser upload) ----------
static bool upOk = false;
static String upWhy;
static bool upAuthOk = false;
static File upFile;
static void handleUploadDone() {
  if (!upAuthOk) { denyAuth(); return; }
  web.send(upOk ? 200 : 500, "text/plain", upOk ? String("ok") : "rejected: " + upWhy);
}
static void handleUpload() {
  HTTPUpload& u = web.upload();
  switch (u.status) {
    case UPLOAD_FILE_START:
      upAuthOk = authOk();
      if (!upAuthOk) { Serial.println("[ota] blocklist upload: auth/CSRF check failed"); break; }
      upOk = false; beginBlocklistSwap(web.clientContentLength());
      upFile = LittleFS.open("/blocklist.new", "w");
      Serial.printf("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upAuthOk && upFile) upFile.write(u.buf, u.currentSize);
      wdtFeed();
      break;
    case UPLOAD_FILE_END:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      upOk = commitNewBlocklist(0, upWhy);
      Serial.printf("[ota] %s -> %u domains\n", upOk ? "OK" : "REJECTED", numHashes);
      break;
    case UPLOAD_FILE_ABORTED:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      LittleFS.remove("/blocklist.new"); if (!swapKeptLive) reopenBlocklist();
      Serial.println("[ota] aborted");
      break;
  }
}

// ---------- remote blocklist auto-update ----------
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r"); if (!f) return;
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim(); if (iv.length()) updateIntervalH = iv.toInt();
  f.close(); if (updateIntervalH < 1) updateIntervalH = 1;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w"); if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.close();
}
static bool fetchBlocklist(String url) {
  url.trim(); if (!url.length()) { updateStatus = "no url set"; return false; }
  Serial.printf("[remote] GET %s\n", url.c_str());
  // The HTTP client resolves names with the DHCP-provided DNS, which may be unreachable (a router
  // without a DNS proxy) or this box itself. Use the configured upstream resolvers for the download.
  // Set on every fetch: a DHCP lease renewal can put the DHCP servers back.
  Serial.printf("[remote] DHCP DNS servers: %s, %s\n", WiFi.dnsIP(0).toString().c_str(), WiFi.dnsIP(1).toString().c_str());
  { IPAddress u1, u2; { Lock l; u1 = upstreamDns; u2 = upstream2; }
    WiFi.setDNS(u1, usableResolver(u2) ? u2 : u1);
    Serial.printf("[remote] resolving with %s\n", u1.toString().c_str()); }
  WiFiClientSecure cs;
  cs.setInsecure();                // blocklist isn't secret -> skip cert pinning
  WiFiClient cl;
  HTTPClient http; http.setTimeout(20000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);  // GitHub release -> CDN redirect
  bool https = url.startsWith("https");
  if (!(https ? http.begin(cs, url) : http.begin(cl, url))) { updateStatus = "begin failed"; return false; }
  int code = http.GET();
  if (code != HTTP_CODE_OK) {
    http.end(); updateStatus = "HTTP " + String(code);
    if (code < 0) updateStatus += " (" + HTTPClient::errorToString(code) + ")";   // transport error, e.g. connection refused
    Serial.printf("[remote] %s, free heap %u, largest block %u\n", updateStatus.c_str(), (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
    return false;
  }
  int len = http.getSize();
  beginBlocklistSwap(len > 0 ? (size_t)len : 0);
  File f = LittleFS.open("/blocklist.new", "w");
  if (!f) { http.end(); updateStatus = "fs open failed"; if (!swapKeptLive) reopenBlocklist(); return false; }
  WiFiClient* stream = http.getStreamPtr(); uint8_t b[1024]; size_t total = 0; uint32_t idle = millis();
  while (http.connected() && (len < 0 || (int)total < len)) {
    wdtFeed();
    size_t avail = stream->available();
    if (avail) { int n = stream->readBytes(b, avail > sizeof(b) ? sizeof(b) : avail); if (n > 0) { f.write(b, n); total += n; idle = millis(); } }
    else { if (millis() - idle > 15000) break; delay(2); }
  }
  f.close(); http.end();
  String why;
  bool ok = commitNewBlocklist(len > 0 ? (size_t)len : 0, why);
  updateStatus = ok ? ("ok: " + String(numHashes) + " domains")
                    : ("rejected: " + why + (swapKeptLive ? " (kept current list)" : ""));
  Serial.printf("[remote] %s\n", updateStatus.c_str());
  return ok;
}

// ---------- firmware OTA (browser upload of firmware.bin -> reboot) ----------
static bool fwAuthOk = false;
static void handleFwUpdateDone() {
  if (!fwAuthOk) { denyAuth(); return; }
  bool ok = !Update.hasError();
  web.send(ok ? 200 : 500, "text/plain", ok ? "ok, rebooting" : "firmware update failed");
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  HTTPUpload& u = web.upload();
  if (u.status == UPLOAD_FILE_START) {
    fwAuthOk = authOk();
    if (!fwAuthOk) { Serial.println("[fw-ota] auth/CSRF check failed, rejecting flash"); return; }
    Serial.printf("[fw-ota] %s\n", u.filename.c_str());
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (!fwAuthOk) return;
    wdtFeed();
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (!fwAuthOk) return;
    if (Update.end(true)) Serial.printf("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    if (!fwAuthOk) return;
    Update.abort();
    Serial.println("[fw-ota] aborted");
  }
}

// ---------- WiFi provisioning (captive portal) ----------
// Try provisioned NVS creds first, then the compile-time secrets.h creds as a
// fallback (so the maintainer's own device + source builders keep working). If
// neither connects, fall through to the config portal.
static bool hasCreds() {
  prefs.begin("wifi", true); bool nvs = prefs.getString("ssid", "").length() > 0; prefs.end();
  return nvs || (WIFI_SSID && *WIFI_SSID && strcmp(WIFI_SSID, "YOUR_WIFI_SSID") != 0);
}
static bool connectWiFi() {
  prefs.begin("wifi", true);
  String ss = prefs.getString("ssid", "");
  String pw = prefs.getString("pass", "");
  prefs.end();
  const char* ssid = ss.length() ? ss.c_str() : WIFI_SSID;
  const char* pass = ss.length() ? pw.c_str() : WIFI_PASS;
  if (!ssid || !*ssid || strcmp(ssid, "YOUR_WIFI_SSID") == 0) return false;  // unconfigured
  Serial.printf("WiFi: connecting to \"%s\"%s\n", ssid, ss.length() ? " (provisioned)" : " (secrets.h)");
  WiFi.mode(WIFI_STA); WiFi.setSleep(false); WiFi.begin(ssid, pass);
#if defined(WIFI_TX_POWER)
  WiFi.setTxPower((wifi_power_t)WIFI_TX_POWER);    // e.g. -DWIFI_TX_POWER=WIFI_POWER_8_5dBm
#endif
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 30000) { delay(250); Serial.print("."); }
  Serial.println();
  return WiFi.status() == WL_CONNECTED;
}

// Setup portal texts. The pages are written in English and carry that as their fallback; this
// small script swaps in German when the browser language is German. Elements: data-i18n = text,
// data-ph = placeholder. The captive-portal browsers on phones run it fine, and without JS the
// English page is still complete.
static const char PORTAL_I18N[] =
  "<script>(function(){if((navigator.language||'').slice(0,2)!='de')return;"
  "var D={h:'WLAN-Einrichtung',intro:'W\u00e4hle dein Netzwerk und gib das Passwort ein. Das Ger\u00e4t startet neu und verbindet sich damit.',"
  "pick:'-- Netzwerk w\u00e4hlen --',typed:'oder WLAN-Namen eingeben',pw:'Passwort',go:'Verbinden',"
  "saved:'Gespeichert. Starte neu und verbinde mich mit',"
  "back:'Verbinde dein Handy wieder mit deinem normalen WLAN. Danach erreichst du das Ger\u00e4t unter'};"
  "document.documentElement.lang='de';document.title=document.title.replace(/ setup$/,' Einrichtung');"
  "[].forEach.call(document.querySelectorAll('[data-i18n]'),function(e){e.textContent=D[e.getAttribute('data-i18n')]});"
  "[].forEach.call(document.querySelectorAll('[data-ph]'),function(e){e.placeholder=D[e.getAttribute('data-ph')]});"
  "})()</script>";

static void handlePortalRoot() {
  String html =
    "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>" BRAND_NAME " setup</title>"
    "<body style='font:16px system-ui,sans-serif;max-width:420px;margin:36px auto;padding:0 16px;background:#0d1117;color:#c9d1d9'>"
    "<h2>" BRAND_NAME "<br><span data-i18n=h style='font-size:.75em;font-weight:400;color:#8b949e'>WiFi setup</span></h2>"
    "<p style='color:#8b949e' data-i18n=intro>Pick your network and enter its password. The device restarts and joins it.</p>"
    "<form method=POST action=/wifisave>"
    // A real <select> is usable on every phone; the datalist this used to be
    // renders an affordance in several in-app browsers but no list, so picking
    // a network looked impossible. Typing the name still covers hidden APs.
    "<select name=s style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>" + portalOpts + "</select>"
    "<input name=s2 placeholder='or type the WiFi name' data-ph=typed style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<input name=p type=password placeholder='Password' data-ph=pw style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<button style='width:100%;padding:12px;margin-top:8px;border-radius:6px;border:0;background:#3fb950;color:#000;font-weight:600;cursor:pointer' data-i18n=go>Connect</button>"
    "</form>" + String(PORTAL_I18N) + "</body>";
  web.send(200, "text/html", html);
}
static void handleWifiSave() {
  String ss = web.arg("s2"); ss.trim();          // typed name wins
  if (!ss.length()) ss = web.arg("s");           // ...otherwise the picked one
  String pw = web.arg("p");
  if (!ss.length()) { web.send(400, "text/plain", "missing WiFi name / WLAN-Name fehlt"); return; }
  prefs.begin("wifi", false); prefs.putString("ssid", ss); prefs.putString("pass", pw); prefs.end();
  web.send(200, "text/html", "<!doctype html><meta charset=utf-8><body style='font:16px system-ui;text-align:center;margin-top:60px'>"
                             "<span data-i18n=saved>Saved. Restarting and joining</span> <b>" + htmlEscape(ss) + "</b>&hellip;<br><br>"
                             "<span data-i18n=back>Reconnect your phone to your normal WiFi, then find the box at</span> <b>adblocker.local</b>." + String(PORTAL_I18N) + "</body>");
  delay(900); ESP.restart();
}
// Never returns — blocks in the portal loop until creds are saved (then reboots).
static void startConfigPortal() {
  // Bring the radio up before the first scan. An unconfigured device gets here
  // straight from connectWiFi() without any WiFi call, and the first scan right
  // after boot can come back empty - which left the network list with no
  // entries at all. Start the station, then retry a few times.
  WiFi.mode(WIFI_STA);
  delay(200);
  int n = 0;
  for (int attempt = 1; attempt <= 3 && n <= 0; attempt++) {
    if (attempt > 1) delay(700);
    n = WiFi.scanNetworks();
    Serial.printf("[setup] scan %d/3: %d networks\n", attempt, n);
  }
  portalOpts = "<option value='' data-i18n=pick>-- pick your network --</option>";
  for (int i = 0; i < n && i < 15; i++) {
    const String s = WiFi.SSID(i);
    portalOpts += "<option value='" + htmlEscape(s) + "'>" + htmlEscape(s) + "</option>";
  }
  uint8_t mac[6]; WiFi.macAddress(mac);
  char ap[24]; snprintf(ap, sizeof(ap), "Adblocker-%02X%02X", mac[4], mac[5]);
  WiFi.mode(WIFI_AP); WiFi.softAP(ap);
  WiFi.setTxPower(WIFI_POWER_8_5dBm);          // the phone is right next to it
  IPAddress apIP = WiFi.softAPIP();
  dnsPortal.start(53, "*", apIP);              // catch-all -> phones pop the captive portal
  web.on("/", handlePortalRoot);
  web.on("/wifisave", HTTP_POST, handleWifiSave);
  web.onNotFound(handlePortalRoot);            // any captive-portal probe -> the form
  web.begin();
  Serial.printf("\n[setup] No WiFi. Join open network \"%s\" and a setup page pops up (or http://%s)\n",
                ap, apIP.toString().c_str());
  // A configured device that merely failed to join (router rebooting, weak signal) must not
  // get stuck here: if nobody is using the portal, reboot and retry WiFi every 3 minutes.
  const bool configured = hasCreds();
  uint32_t t0 = millis();
  while (true) {
    dnsPortal.processNextRequest(); web.handleClient(); delay(2);
    if (WiFi.softAPgetStationNum() > 0) t0 = millis();          // someone is setting it up
    if (configured && millis() - t0 > 180000UL) { Serial.println("[setup] retrying WiFi"); ESP.restart(); }
  }
}

// Keep a freshly OTA-flashed image "pending" until loop() has seen WiFi up for OTA_CONFIRM_MS;
// if it crashes, hangs (watchdog) or never reaches WiFi, the bootloader returns to the old image.
extern "C" bool verifyRollbackLater() { return true; }

static void dnsTask(void*) {
  esp_task_wdt_add(NULL);
  for (;;) {
    esp_task_wdt_reset();
    {
      Lock l;
      if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) { blockingOn = true; resumeAt = 0; }
      handleDns();
      ledTick();
    }
    vTaskDelay(1);   // 1 tick = 1 ms: lets the web task take the lock, and keeps the chip cool when idle
  }
}

void setup() {
  stateMtx = xSemaphoreCreateRecursiveMutex();
  Serial.begin(115200); delay(300);
  Serial.println("\n[adblocker] booting");
  if (LED_BLOCKED_PIN >= 0) { pinMode(LED_BLOCKED_PIN, OUTPUT); digitalWrite(LED_BLOCKED_PIN, LOW); }
  if (LED_ALLOWED_PIN >= 0) { pinMode(LED_ALLOWED_PIN, OUTPUT); digitalWrite(LED_ALLOWED_PIN, LOW); }
  // LED self-test at power-on: red, then green, so wiring and colours can be checked by eye.
  if (LED_BLOCKED_PIN >= 0) { digitalWrite(LED_BLOCKED_PIN, HIGH); delay(250); digitalWrite(LED_BLOCKED_PIN, LOW); }
  if (LED_ALLOWED_PIN >= 0) { digitalWrite(LED_ALLOWED_PIN, HIGH); delay(250); digitalWrite(LED_ALLOWED_PIN, LOW); }
#ifdef OLED_ENABLED
  oledInit();
#endif
  if (!LittleFS.begin(true)) Serial.println("LittleFS FAILED");
  openBlocklist();
  if (numHashes) Serial.printf("blocklist: %u domains\n", numHashes);
  loadCustom(); loadBanned(); loadUpdateCfg(); upstreamLoad(); upstream2Load();
  Serial.printf("custom: %d, banned: %d\n", numCustom, numBanned);
  Serial.printf("[mem] free heap %u bytes\n", (unsigned)ESP.getFreeHeap());

  // Hold BOOT at power-on to wipe saved WiFi and force the setup portal.
  const int BOOT_PIN = 0;     // BOOT button (GPIO0)
  pinMode(BOOT_PIN, INPUT_PULLUP);
  if (digitalRead(BOOT_PIN) == LOW) { delay(60);
    if (digitalRead(BOOT_PIN) == LOW) { prefs.begin("wifi", false); prefs.clear(); prefs.end();
      Serial.println("[setup] BOOT held -> cleared saved WiFi"); } }

  if (!connectWiFi()) startConfigPortal();   // portal blocks + reboots on save; returns only when connected
  Serial.printf("WiFi up: %s\n", WiFi.localIP().toString().c_str());
  upstreamApply();                              // DHCP is up now (matters for "router" mode)
  Serial.printf("upstream DNS: %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
  if (MDNS.begin("adblocker")) { MDNS.addService("http", "tcp", 80); Serial.println("dashboard: http://adblocker.local"); }

  if (strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0)
    Serial.println("[WARN] secrets.h still has placeholder WEB_PASS/OTA_PASS — those are public "
                    "(they're in the repo's example file). Set real values before trusting this "
                    "device on a network you don't fully control.");

  dnsServer.begin(DNS_PORT); upstreamCli.begin(0);
  { const char* hdrs[] = { CSRF_HEADER }; web.collectHeaders(hdrs, 1); }   // needed for requireAuth()'s CSRF check
  web.on("/", []() { sendDashboard(); });
  web.on("/stats.json", handleStats);
  web.on("/log.json", handleLog);
  web.on("/logcfg", []() {                    // /logcfg?on=1|0 (off wipes the buffer) and/or ?clear=1
    if (!requireAuth()) return;
    bool noMem = false;
    { Lock l;
      if (web.hasArg("on")) {
        const bool on = web.arg("on") == "1";
        if (on && !logBuf) logBuf = (LogEntry*)calloc(LOG_ENTRIES, sizeof(LogEntry));
        if (!on) { free(logBuf); logBuf = nullptr; }
        logBase = logSeq; logOn = on && logBuf;
        noMem = on && !logBuf;
      }
      if (web.hasArg("clear")) logClear(); }
    if (noMem) { web.send(500, "text/plain", "out of memory"); return; }
    web.send(200, "text/plain", logOn ? "on" : "off");
  });
  web.on("/ban", handleBan);
  web.on("/addblock", []() { if (!requireAuth()) return; { Lock l; addCustom(web.arg("d")); } web.send(200, "text/plain", "ok"); });
  web.on("/unblock", []() { if (!requireAuth()) return; { Lock l; removeCustom(web.arg("d")); } web.send(200, "text/plain", "ok"); });
  web.on("/pause", []() {                    // /pause?s=300  (0 or absent = indefinite)
    if (!requireAuth()) return;
    long s = web.hasArg("s") ? web.arg("s").toInt() : 0;
    { Lock l; blockingOn = false; resumeAt = (s > 0) ? millis() + (uint32_t)s * 1000UL : 0; }
    web.send(200, "text/plain", "paused");
  });
  web.on("/resume", []() { if (!requireAuth()) return; { Lock l; blockingOn = true; resumeAt = 0; } web.send(200, "text/plain", "resumed"); });
  web.on("/forgetwifi", []() { if (!requireAuth()) return; web.send(200, "text/plain", "cleared — rebooting into setup portal");
    prefs.begin("wifi", false); prefs.clear(); prefs.end(); delay(500); ESP.restart(); });
  web.on("/restart", []() { if (!requireAuth()) return; web.send(200, "text/plain", "restarting"); delay(500); ESP.restart(); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);      // blocklist OTA (auth inside handleUpload)
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);  // firmware OTA (auth inside handleFwUpload)
  web.on("/fetchnow", []() { if (!requireAuth()) return; fetchBlocklist(updateUrl); web.send(200, "text/plain", updateStatus); });
  web.on("/setupdate", []() {
    if (!requireAuth()) return;
    if (web.hasArg("u")) updateUrl = web.arg("u");
    if (web.hasArg("h")) { updateIntervalH = web.arg("h").toInt(); if (updateIntervalH < 1) updateIntervalH = 1; }
    saveUpdateCfg(); web.send(200, "text/plain", "ok");
  });
  web.on("/setdns", []() {               // /setdns?ip=x.x.x.x | ?router=1 | ?reset=1 (built-in)
    if (!requireAuth()) return;
    Lock l;
    if (web.hasArg("ip2")) {             // secondary (failover) resolver; empty value removes it
      String v = web.arg("ip2"); v.trim(); IPAddress a;
      if (v.length()) {
        if (!a.fromString(v)) { web.send(400, "text/plain", "not an IPv4 address"); return; }
        if (!usableResolver(a)) { web.send(400, "text/plain", "0.0.0.0 / broadcast is not a resolver"); return; }
        if (a == WiFi.localIP()) { web.send(400, "text/plain", "that is this device; pick another resolver"); return; }
      }
      upstream2 = a; upstream2Save(); upFails = 0;
      web.send(200, "text/plain", v.length() ? v : String("removed")); return;
    }
    if (web.hasArg("reset")) upstreamMode = UP_BUILTIN;
    else if (web.hasArg("router")) upstreamMode = UP_ROUTER;
    else {
      IPAddress v;
      if (!v.fromString(web.arg("ip"))) { web.send(400, "text/plain", "not an IPv4 address"); return; }
      if (!usableResolver(v)) { web.send(400, "text/plain", "0.0.0.0 / broadcast is not a resolver"); return; }
      if (v == WiFi.localIP()) { web.send(400, "text/plain", "that is this device; pick another resolver"); return; }
      upstreamSaved = v; upstreamMode = UP_CUSTOM;
    }
    upstreamSave(); upstreamApply(); respCacheFlush();
    Serial.printf("[dns] upstream -> %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
    web.send(200, "text/plain", upstreamDns.toString());
  });
  web.begin();
  ArduinoOTA.setHostname("adblocker");   // pio run -t upload --upload-port adblocker.local
  ArduinoOTA.setPassword(OTA_PASS);      // network OTA was unauthenticated upstream
  ArduinoOTA.onStart([]() { wdtFeed(); });
  ArduinoOTA.onProgress([](unsigned int, unsigned int) { wdtFeed(); });   // handle() blocks for the whole transfer
  ArduinoOTA.begin();

  // Supervision: raise the task watchdog to WDT_TIMEOUT_MS, subscribe this (loop) task and start
  // the DNS task, which subscribes itself.
  esp_task_wdt_config_t wdt; wdt.timeout_ms = WDT_TIMEOUT_MS; wdt.idle_core_mask = 1; wdt.trigger_panic = true;
  esp_task_wdt_reconfigure(&wdt);
  esp_task_wdt_add(NULL);
  xTaskCreate(dnsTask, "dns", 8192, nullptr, 2, nullptr);
  Serial.println("DNS :53 + dashboard :80 + OTA up");
}

static uint32_t wifiUpSince = 0, wifiDownSince = 0;
static bool otaConfirmed = false;

void loop() {
  wdtFeed();
  uptimeMs();
  ArduinoOTA.handle();
  web.handleClient();
  const uint32_t now = millis();
  if (WiFi.status() == WL_CONNECTED) {
    wifiDownSince = 0;
    if (!wifiUpSince) wifiUpSince = now | 1;
    if (!otaConfirmed && now - wifiUpSince >= OTA_CONFIRM_MS) {
      otaConfirmed = true;
      if (esp_ota_mark_app_valid_cancel_rollback() == ESP_OK) Serial.println("[ota] new firmware confirmed");
    }
  } else {
    wifiUpSince = 0;
    if (!wifiDownSince) wifiDownSince = now | 1;
    else if (now - wifiDownSince >= WIFI_LOST_RESTART_MS) { Serial.println("[wifi] down too long, restarting"); delay(100); ESP.restart(); }
  }
  if (updateUrl.length()) {               // periodic remote blocklist auto-update
    if (lastCheckMs == 0) lastCheckMs = now;   // skip an immediate fetch on boot
    else if (now - lastCheckMs >= updateIntervalH * 3600000UL) { lastCheckMs = now; fetchBlocklist(updateUrl); }
  }
#ifdef OLED_ENABLED
  {
#if OLED_TIMEOUT_S > 0
    if (digitalRead(OLED_WAKE_PIN) == LOW) oledWake();   // BOOT button wakes the display
#endif
    static uint32_t oledLast = 0;
    if (now - oledLast >= 1000) {
      oledLast = now;
      OledData d;
      { Lock l;
        d.blocked = totalBlocked; d.allowed = totalAllowed; d.domains = numHashes;
        d.blockingOn = blockingOn;
        d.resumeInS = (!blockingOn && resumeAt) ? (resumeAt - now) / 1000 : 0;
      }
      d.wifiOk = WiFi.status() == WL_CONNECTED;
      d.ip = (uint32_t)WiFi.localIP(); d.rssi = WiFi.RSSI(); d.upS = (uint32_t)(uptimeMs() / 1000);
      oledUpdate(d);
    }
  }
#endif
  delay(1);
}
