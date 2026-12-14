#!/usr/bin/env python3
"""Preprocess hosts/domain blocklists into a bucketed truncated-FNV-1a hash blob
for the ad-blocker firmware. Hashes live in flash and are looked up on the
device, so no PSRAM is needed.

HASH_BYTES MUST match the firmware (src/main.cpp). 5 bytes (40-bit) keeps
~0 collisions up to ~500k domains.

File format v2 (all integers little-endian), must match src/main.cpp:
  0   4  magic 'ADBL'
  4   1  format version (2)
  5   1  bytes stored per entry (3)
  6   1  bucket bits (16): the top 16 of the 40 hash bits pick the bucket
  7   1  reserved (0)
  8   4  entry count
  12  4  CRC32 (zlib) of everything after the header
  16  3*(65536+1)  bucket table: index of the first entry of each bucket, plus the
                   total count as the end marker (24-bit, so max 2^24-1 entries)
  ..  3*count      the low 24 bits of each hash, ascending within its bucket
Compared to the old flat 5-byte format this saves 2 bytes per entry for a fixed
~192 KB table: smaller from ~98k entries on (default list ~112k: slightly smaller,
250k: ~24 %, 537k: ~33 %).

Usage: build_blocklist.py [out.bin] [src ...]
  src = local file or URL. With none given, downloads a balanced daily-driver set
  (StevenBlack base + Hagezi Light) ~= 100k entries: blocks ads/trackers/malware
  but leaves WhatsApp/Instagram/social/messaging working.

  For the aggressive "test the limits" build (~500k, also blocks social/messaging):
    build_blocklist.py blocklist.bin \\
      https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts \\
      https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt
"""
import re
import sys, os, urllib.request, zlib

HASH_BYTES = 5                          # 40-bit hashes -- must match firmware
MASK = (1 << (HASH_BYTES * 8)) - 1
MAGIC = b'ADBL'                         # container format -- must match firmware
VERSION = 2
SUFFIX_BYTES = 3                        # stored per entry
SUFFIX_BITS = SUFFIX_BYTES * 8
SUFFIX_MASK = (1 << SUFFIX_BITS) - 1
BUCKET_BITS = HASH_BYTES * 8 - SUFFIX_BITS
BUCKETS = 1 << BUCKET_BITS
HEADER_BYTES = 16
TABLE_BYTES = (BUCKETS + 1) * 3
FNV_OFFSET = 0xcbf29ce484222325
FNV_PRIME  = 0x100000001b3
U64 = (1 << 64) - 1

# Daily driver that FITS alongside dual-OTA firmware slots (~250k domain budget):
# ads + trackers + malware, WhatsApp/social keep working. ~100k entries / 0.5 MB
# (Hagezi's wildcard lists drop subdomains the firmware's parent-matching already covers).
# Want more? swap light-onlydomains.txt -> pro-onlydomains.txt is 370k and ONLY fits the
# single-app (no-OTA) partition table.
DEFAULT_SOURCES = [
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',            # base: ads + malware
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt',  # Hagezi Light (wildcard = domain + subdomains)
]

# ||domain^  or  @@||domain^  optionally followed by $modifiers
ADG = re.compile(r'^(@@)?\|\|([a-z0-9._-]+)\^?(\$.*)?$', re.I)

ALLOW_MISSING = False

def fnv(b: bytes) -> int:
    h = FNV_OFFSET
    for c in b:
        h = ((h ^ c) * FNV_PRIME) & U64
    return h & MASK                      # truncate to HASH_BYTES

def pack(hashes) -> bytes:
    """hashes: sorted, unique HASH_BYTES-wide ints -> v2 blocklist file contents."""
    n = len(hashes)
    if n >= 1 << 24:
        raise ValueError(f'{n:,} entries do not fit the 24-bit bucket offsets')
    counts = [0] * BUCKETS
    for h in hashes:
        counts[h >> SUFFIX_BITS] += 1
    table = bytearray()
    start = 0
    for c in counts:
        table += start.to_bytes(3, 'little')
        start += c
    table += start.to_bytes(3, 'little')
    payload = b''.join((h & SUFFIX_MASK).to_bytes(SUFFIX_BYTES, 'little') for h in hashes)
    body = bytes(table) + payload
    header = (MAGIC + bytes([VERSION, SUFFIX_BYTES, BUCKET_BITS, 0]) + n.to_bytes(4, 'little')
              + (zlib.crc32(body) & 0xffffffff).to_bytes(4, 'little'))
    return header + body

def norm(d: str) -> str:
    d = d.strip().lower().lstrip('*').lstrip('.').rstrip('.')
    return d[4:] if d.startswith('www.') else d

def read_source(src: str) -> str:
    if os.path.exists(src):
        return open(src, errors='ignore').read()
    print(f'  downloading {src} ...', file=sys.stderr)
    return urllib.request.urlopen(src, timeout=180).read().decode('utf-8', 'ignore')

def main():
    global ALLOW_MISSING
    args = [a for a in sys.argv[1:] if a != '--allow-missing']
    ALLOW_MISSING = '--allow-missing' in sys.argv[1:]
    out = args[0] if args else 'blocklist.bin'
    sources = args[1:] if len(args) > 1 else DEFAULT_SOURCES

    domains, allow = set(), set()
    skipped = 0
    for src in sources:
        try:
            data = read_source(src)
        except Exception as e:
            # Fail loudly: silently dropping a source shrinks the list without anyone noticing
            # (happened when Hagezi retired domains/light.txt). Pass --allow-missing to continue.
            print(f'  !! FAILED to read {src}: {e}', file=sys.stderr)
            if not ALLOW_MISSING: sys.exit(1)
            continue
        for line in data.splitlines():
            s = line.strip()
            if s.startswith(('||', '@@')):
                line = s                   # AdGuard/ABP syntax: never treat as hosts comment
            elif not s.startswith('#') and ('##' in s or '#@#' in s or '#?#' in s or '#%#' in s):
                skipped += 1; continue    # cosmetic rule (baidu.com##div.ad) — the old
                                          # split('#') heuristic ate '##' and added the
                                          # bare domain (baidu.com!) to the blocklist
            else:
                line = s.split('#', 1)[0].strip()
            if not line or line[0] in '!/[':
                continue
            # AdGuard / ABP basic rules: ||example.com^  and allow rules @@||example.com^
            m = ADG.match(line)
            if m:
                if m.group(3):            # has $modifiers (client/dnstype/etc.) -> can't express, skip
                    skipped += 1; continue
                (allow if m.group(1) else domains).add(norm(m.group(2)))
                continue
            if line.startswith(('||', '@@', '|')) or any(c in line for c in '^$*'):
                skipped += 1; continue    # other adblock syntax (regex, wildcards, cosmetic) -> skip
            parts = line.split()
            if parts[0] in ('0.0.0.0','127.0.0.1','::1','::'):
                entries = parts[1:]
            else:
                entries = parts if len(parts) == 1 else []
            for d in entries:
                d = norm(d)
                if '.' in d and ' ' not in d:
                    domains.add(d)
    if allow:
        before = len(domains); domains -= allow
        print(f'allowlisted      : {before - len(domains):,} removed ({len(allow):,} @@ rules)', file=sys.stderr)
    if skipped:
        print(f'skipped rules    : {skipped:,} (adblock syntax that a DNS hash list cannot express)', file=sys.stderr)

    hashes = sorted(fnv(d.encode()) for d in domains)
    collisions = len(hashes) - len(set(hashes))
    uniq = sorted(set(hashes))                       # one entry per distinct hash
    blob = pack(uniq)
    with open(out, 'wb') as f:
        f.write(blob)

    n, size = len(uniq), len(blob)
    print(f'source domains   : {len(domains):,}')
    print(f'hash entries     : {n:,}  ({HASH_BYTES*8}-bit hashes, {SUFFIX_BYTES} bytes stored + {BUCKET_BITS}-bit bucket)')
    print(f'collisions       : {collisions}  (domains sharing a hash -> over-block)')
    print(f'flash blob       : {size:,} bytes  ({size/1024/1024:.2f} MB)  -> {out}')
    print(f'lookup           : 2 reads/query (bucket table + bucket entries)')

if __name__ == '__main__':
    main()
