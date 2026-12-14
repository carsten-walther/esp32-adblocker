#!/usr/bin/env python3
"""Closed-loop DNS benchmark for the ESP32 blocker (stdlib only).

Default mode sends queries for unique random subdomains of a blocked domain
(r<random>.doubleclick.net): every query misses the answer cache and costs two blocklist
lookups in flash (the full name misses, the parent domain hits), and nothing is forwarded
upstream, so the result reflects the blocklist lookup + UDP/WiFi handling. --allowed sends
unique random names under example.com instead, which are forwarded upstream (dominated by
upstream latency).

IMPORTANT: the device rate-limits each client (RATE_QPS=100/s sustained, RATE_BURST=300 by
default). Queries over that are dropped and show up here as timeouts. To measure the lookup
itself, build the firmware for the test with e.g.
  build_flags = ... -DRATE_QPS=100000 -DRATE_BURST=100000
and go back to the defaults afterwards. This sends real load: run it only against your own
device, on your own network.

Usage: dns_bench.py DEVICE_IP [--count N] [--workers K] [--domain D] [--allowed] [--timeout S]
"""
import argparse
import random
import socket
import statistics
import struct
import threading
import time


def query(name: str, qid: int) -> bytes:
    q = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\x00'
    return struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0) + q + struct.pack('>HH', 1, 1)


def worker(ip, port, names, timeout, out, lock):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    for name in names:
        qid = random.getrandbits(16)
        t0 = time.perf_counter()
        s.sendto(query(name, qid), (ip, port))
        try:
            data, _ = s.recvfrom(2048)
            dt = time.perf_counter() - t0
            ok = len(data) >= 12 and struct.unpack('>H', data[:2])[0] == qid
            sinkholed = ok and (struct.unpack('>H', data[6:8])[0] >= 1) and data[-4:] == b'\x00\x00\x00\x00'
            with lock:
                out.append((ok, sinkholed, dt))
        except socket.timeout:
            with lock:
                out.append((False, False, None))
    s.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('ip')
    ap.add_argument('--port', type=int, default=53)
    ap.add_argument('--count', type=int, default=2000)
    ap.add_argument('--workers', type=int, default=4)
    ap.add_argument('--domain', default='doubleclick.net', help='blocked domain to build names from (default mode)')
    ap.add_argument('--allowed', action='store_true', help='use unique names under example.com (forwarded upstream)')
    ap.add_argument('--cached', action='store_true', help='query one fixed name (answered from the cache, no flash lookup) to separate the lookup cost')
    ap.add_argument('--timeout', type=float, default=1.0)
    a = ap.parse_args()

    base = 'example.com' if a.allowed else a.domain
    if a.cached:
        names = [f'cached-probe.{base}'] * a.count
    else:
        names = [f'r{random.getrandbits(48):012x}.{base}' for _ in range(a.count)]
    chunks = [names[i::a.workers] for i in range(a.workers)]
    out, lock = [], threading.Lock()
    threads = [threading.Thread(target=worker, args=(a.ip, a.port, c, a.timeout, out, lock)) for c in chunks]
    t0 = time.perf_counter()
    for t in threads: t.start()
    for t in threads: t.join()
    wall = time.perf_counter() - t0

    lat = sorted(dt for ok, _, dt in out if ok and dt is not None)
    replies, timeouts = len(lat), sum(1 for ok, _, _ in out if not ok)
    sink = sum(1 for ok, s, _ in out if ok and s)
    kind = 'allowed (forwarded)' if a.allowed else 'blocked-parent'
    print(f'mode            : {kind} ({"one fixed name, cached" if a.cached else "unique names"}) @ {base}')
    print(f'sent / replies  : {a.count} / {replies}   timeouts: {timeouts}')
    if not a.allowed:
        print(f'sinkholed 0.0.0.0: {sink} of {replies}' + ('   <-- 0 means the domain is not on the list or blocking is off' if replies and not sink else ''))
    print(f'throughput      : {replies / wall:.0f} replies/s over {wall:.1f} s ({a.workers} workers)')
    if lat:
        ms = lambda x: f'{x * 1000:.1f} ms'
        print(f'latency         : median {ms(statistics.median(lat))}, p95 {ms(lat[int(len(lat) * 0.95) - 1])}, max {ms(lat[-1])}')
    if timeouts > a.count * 0.05:
        print('NOTE: >5% timeouts. Check the rate limit (see --help) before drawing conclusions.')


if __name__ == '__main__':
    main()
