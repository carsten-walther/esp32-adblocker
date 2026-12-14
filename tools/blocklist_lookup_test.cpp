// Host test harness for src/blocklist_format.h (the code the firmware runs), driven by
// tools/test_blocklist_format.py. Not part of the firmware build.
//   blocklist_lookup_test lookup FILE HASHES.txt   -> prints "<hits> <total>"
//   blocklist_lookup_test validate FILE            -> prints "ok" or the reason
// HASHES.txt: one decimal 40-bit hash per line.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "../src/blocklist_format.h"

struct FileReader {
  FILE* f;
  bool read(uint32_t ofs, uint8_t* dst, size_t n) { return fseek(f, ofs, SEEK_SET) == 0 && fread(dst, 1, n, f) == n; }
};

static long fileSize(FILE* f) { fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET); return n; }

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  FILE* f = fopen(argv[2], "rb");
  if (!f) { puts("cannot open"); return 2; }
  size_t sz = (size_t)fileSize(f);
  uint8_t hd[bl::HEADER_BYTES]; uint32_t n = 0;
  if (fread(hd, 1, sizeof(hd), f) != sizeof(hd) || !bl::headerOk(hd, sz, n)) { puts("bad header"); return 1; }

  if (!strcmp(argv[1], "validate")) {                      // same loop as validBlocklistFile() in main.cpp
    bl::Check chk(n);
    uint8_t b[300];
    size_t len;
    while ((len = fread(b, 1, sizeof(b), f)) > 0)
      if (!chk.feed(b, len)) { printf("corrupt table %u\n", (unsigned)chk.entry); return 1; }
    const char* r = chk.finish(sz, bl::le32(hd + 12));
    puts(r ? r : "ok");
    return r ? 1 : 0;
  }

  if (!strcmp(argv[1], "lookup") && argc == 4) {
    FileReader rd{f};
    uint8_t rangeBuf[256 * bl::SUFFIX_BYTES];
    FILE* in = fopen(argv[3], "r");
    unsigned long long h; long hits = 0, total = 0;
    while (fscanf(in, "%llu", &h) == 1) { total++; hits += bl::contains(rd, n, h, rangeBuf, 256); }
    printf("%ld %ld\n", hits, total);
    return 0;
  }
  return 2;
}
