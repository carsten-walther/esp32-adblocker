"""Tests the firmware's blocklist code (src/blocklist_format.h) against files written by
tools/build_blocklist.py. Compiles tools/blocklist_lookup_test.cpp with the host C++ compiler;
skipped if none is found."""
import pathlib
import random
import shutil
import subprocess
import tempfile
import unittest

from build_blocklist import MASK, SUFFIX_BITS, HEADER_BYTES, TABLE_BYTES, pack

HERE = pathlib.Path(__file__).resolve().parent
COMPILER = shutil.which('c++') or shutil.which('g++') or shutil.which('clang++')


@unittest.skipUnless(COMPILER, 'no host C++ compiler')
class BlocklistFormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = pathlib.Path(cls.tmp.name)
        cls.exe = cls.dir / 'lookup_test'
        subprocess.run([COMPILER, '-std=c++11', '-O2', '-Wall', '-o', str(cls.exe),
                        str(HERE / 'blocklist_lookup_test.cpp')], check=True)
        rnd = random.Random(1)
        cls.hashes = {rnd.getrandbits(40) for _ in range(50000)}
        cls.hashes |= {(7 << SUFFIX_BITS) | i * 3 for i in range(1000)}   # overfull bucket (> 256 entries)
        cls.hashes |= {0, MASK}
        cls.hashes = sorted(cls.hashes)
        cls.blob = pack(cls.hashes)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_exe(self, *args):
        return subprocess.run([str(self.exe), *map(str, args)], capture_output=True, text=True)

    def write(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def hashes_file(self, name, values):
        path = self.dir / name
        path.write_text('\n'.join(str(v) for v in values))
        return path

    def test_every_stored_hash_is_found(self):
        blob = self.write('good.bin', self.blob)
        out = self.run_exe('lookup', blob, self.hashes_file('in.txt', self.hashes)).stdout.split()
        self.assertEqual(out, [str(len(self.hashes))] * 2)

    def test_absent_hashes_are_not_found(self):
        blob = self.write('good.bin', self.blob)
        present = set(self.hashes)
        rnd = random.Random(2)
        absent = [x for x in (rnd.getrandbits(40) for _ in range(20000)) if x not in present]
        absent += [(7 << SUFFIX_BITS) | i * 3 + 1 for i in range(1000)]   # misses inside the overfull bucket
        out = self.run_exe('lookup', blob, self.hashes_file('out.txt', absent)).stdout.split()
        self.assertEqual(out, ['0', str(len(absent))])

    def test_valid_file_passes_validation(self):
        r = self.run_exe('validate', self.write('good.bin', self.blob))
        self.assertEqual((r.returncode, r.stdout.strip()), (0, 'ok'))

    def test_flipped_payload_byte_fails_crc(self):
        bad = bytearray(self.blob)
        bad[-1] ^= 0x01
        r = self.run_exe('validate', self.write('bad_crc.bin', bytes(bad)))
        self.assertEqual((r.returncode, r.stdout.strip()), (1, 'CRC mismatch'))

    def test_decreasing_bucket_table_is_rejected(self):
        bad = bytearray(self.blob)
        i = HEADER_BYTES + 3 * 100                        # table entry 100 -> beyond the entry count
        bad[i:i + 3] = (len(self.hashes) + 5).to_bytes(3, 'little')
        r = self.run_exe('validate', self.write('bad_table.bin', bytes(bad)))
        self.assertEqual(r.returncode, 1)
        self.assertIn('corrupt table', r.stdout)

    def test_truncated_and_old_format_files_are_rejected(self):
        r = self.run_exe('validate', self.write('trunc.bin', self.blob[:-3]))
        self.assertEqual((r.returncode, r.stdout.strip()), (1, 'bad header'))
        old = b''.join(h.to_bytes(5, 'little') for h in self.hashes)   # headerless 5-byte list
        r = self.run_exe('validate', self.write('old.bin', old))
        self.assertEqual((r.returncode, r.stdout.strip()), (1, 'bad header'))
        self.assertGreater(len(self.blob), HEADER_BYTES + TABLE_BYTES)


if __name__ == '__main__':
    unittest.main()
