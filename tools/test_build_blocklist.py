import pathlib
import subprocess
import sys
import tempfile
import unittest
import zlib

from build_blocklist import (BUCKETS, HASH_BYTES, HEADER_BYTES, MAGIC, MASK, SUFFIX_BITS,
                             SUFFIX_MASK, TABLE_BYTES, fnv, pack)


def parse(data):
    """Decode a v2 blocklist the way the firmware reads it; returns the set of hashes."""
    assert data[:4] == MAGIC
    assert data[4:8] == bytes([2, 3, 16, 0])
    count = int.from_bytes(data[8:12], 'little')
    assert int.from_bytes(data[12:16], 'little') == zlib.crc32(data[HEADER_BYTES:]) & 0xffffffff
    assert len(data) == HEADER_BYTES + TABLE_BYTES + 3 * count
    table = [int.from_bytes(data[HEADER_BYTES + 3 * i:HEADER_BYTES + 3 * i + 3], 'little')
             for i in range(BUCKETS + 1)]
    assert table[0] == 0 and table[-1] == count and table == sorted(table)
    payload = data[HEADER_BYTES + TABLE_BYTES:]
    hashes = set()
    for bucket in range(BUCKETS):
        suffixes = [int.from_bytes(payload[3 * i:3 * i + 3], 'little')
                    for i in range(table[bucket], table[bucket + 1])]
        assert suffixes == sorted(set(suffixes))
        hashes.update((bucket << SUFFIX_BITS) | s for s in suffixes)
    return hashes


def build(source_text):
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        source = root / 'source.txt'
        output = root / 'blocklist.bin'
        source.write_text(source_text, encoding='utf-8')
        subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                        str(output), str(source)], check=True, capture_output=True, text=True)
        return output.read_bytes()


class BuildBlocklistTests(unittest.TestCase):
    def test_cosmetic_rules_do_not_leak_domains(self):
        # 'domain##selector' cosmetic rules must be skipped entirely — the old
        # split('#') comment heuristic ate '##' and added the bare domain
        # (baidu.com, qq.com, github.com ...) to the blocklist.
        data = build('||ads.example.com^\n'
                     'baidu.com##div.ad\n'
                     'example.org#@#.ad\n'
                     'tmall.com#?#.popup\n'
                     '# plain hosts comment\n')
        self.assertEqual(parse(data), {fnv(domain.encode()) for domain in ('ads.example.com',)})

    def test_hosts_line_includes_every_domain(self):
        data = build('0.0.0.0 ads.example.com tracker.example.com # comment\n'
                     '127.0.0.1 metrics.example.com\n')
        expected = {fnv(domain.encode()) for domain in
                    ('ads.example.com', 'tracker.example.com', 'metrics.example.com')}
        self.assertEqual(parse(data), expected)

    def test_pack_roundtrip_edges_and_shared_bucket(self):
        hashes = sorted({0, 1, SUFFIX_MASK, SUFFIX_MASK + 1, (5 << SUFFIX_BITS) | 7,
                         (5 << SUFFIX_BITS) | 8, (5 << SUFFIX_BITS) | SUFFIX_MASK, MASK})
        self.assertEqual(parse(pack(hashes)), set(hashes))

    def test_pack_size_is_header_table_and_three_bytes_per_entry(self):
        hashes = list(range(0, 1000 << SUFFIX_BITS, 1 << SUFFIX_BITS))
        self.assertEqual(len(pack(hashes)), HEADER_BYTES + TABLE_BYTES + 3 * len(hashes))
        self.assertEqual(HASH_BYTES, 5)


if __name__ == '__main__':
    unittest.main()
