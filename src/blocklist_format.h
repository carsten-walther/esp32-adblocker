// Blocklist file format v2: constants, header check, validation and lookup.
// Pure C++ (no Arduino/LittleFS), shared by the firmware (src/main.cpp) and the host test
// (tools/blocklist_lookup_test.cpp, run by tools/test_blocklist_format.py).
// Keep in sync with tools/build_blocklist.py, which writes the format:
//   16-byte header | (BUCKETS + 1) x 3-byte bucket table | 3-byte hash suffixes
// The top BUCKET_BITS of the 40-bit hash pick the bucket, the low 24 bits are stored.
// The table holds each bucket's first entry index (plus the total as end marker).
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace bl {

static const int      SUFFIX_BYTES  = 3;
static const int      BUCKET_BITS   = 16;
static const uint32_t BUCKETS       = 1u << BUCKET_BITS;
static const uint8_t  VERSION       = 2;
static const uint32_t HEADER_BYTES  = 16;
static const uint32_t TABLE_BYTES   = (BUCKETS + 1) * 3;
static const uint32_t PAYLOAD_OFS   = HEADER_BYTES + TABLE_BYTES;

static inline uint32_t le24(const uint8_t* b) { return b[0] | (b[1] << 8) | ((uint32_t)b[2] << 16); }
static inline uint32_t le32(const uint8_t* b) { return le24(b) | ((uint32_t)b[3] << 24); }

// Header sane for a v2 list of exactly fileSize bytes? Sets count to its entry count.
static inline bool headerOk(const uint8_t* hd, size_t fileSize, uint32_t& count) {
  if (memcmp(hd, "ADBL", 4) || hd[4] != VERSION || hd[5] != SUFFIX_BYTES || hd[6] != BUCKET_BITS || hd[7]) return false;
  count = le32(hd + 8);
  return count && count < (1u << 24) && fileSize == (size_t)PAYLOAD_OFS + (size_t)count * SUFFIX_BYTES;
}

// zlib CRC32; start with 0xFFFFFFFF, invert the final value.
static inline uint32_t crc32Update(uint32_t crc, const uint8_t* p, size_t n) {
  while (n--) {
    crc ^= *p++;
    for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
  }
  return crc;
}

// Streaming check of everything after the header: feed() it the bytes in order, any chunk size.
// The bucket table must start at 0, never decrease and end at the entry count; the CRC32
// covers table + entries. Order within a bucket is covered by the CRC only.
struct Check {
  uint32_t n, crc = 0xFFFFFFFFu, prev = 0, acc = 0, entry = 0;
  int nb = 0;
  size_t total = 0;
  explicit Check(uint32_t count) : n(count) {}

  // false = corrupt bucket table; `entry` is the offending table index.
  bool feed(const uint8_t* b, size_t len) {
    crc = crc32Update(crc, b, len);
    total += len;
    for (size_t k = 0; k < len && entry <= BUCKETS; k++) {
      acc |= (uint32_t)b[k] << (8 * nb);
      if (++nb < 3) continue;
      bool bad = (entry == 0) ? acc != 0 : (acc < prev || acc > n);
      if (entry == BUCKETS && acc != n) bad = true;
      if (bad) return false;
      prev = acc; acc = 0; nb = 0; entry++;
    }
    return true;
  }
  // nullptr = valid, otherwise the reason. fileSize = whole file incl. header.
  const char* finish(size_t fileSize, uint32_t wantCrc) const {
    if (total != fileSize - HEADER_BYTES || entry <= BUCKETS) return "unreadable";
    if (~crc != wantCrc) return "CRC mismatch";
    return nullptr;
  }
};

// Is hash h (low 40 bits) in the list? Reader needs: bool read(uint32_t offset, uint8_t* dst, size_t n).
// A bucket of up to maxRange entries is read into rangeBuf (maxRange * SUFFIX_BYTES bytes) and
// scanned; a larger one is binary-searched, so no hash is ever missed.
template <class Reader>
static inline bool contains(Reader& rd, uint32_t numHashes, uint64_t h, uint8_t* rangeBuf, uint32_t maxRange) {
  if (numHashes == 0) return false;
  uint32_t bucket = (uint32_t)(h >> (SUFFIX_BYTES * 8));            // top 16 of the 40 bits
  uint32_t suffix = (uint32_t)(h & ((1u << (SUFFIX_BYTES * 8)) - 1));

  uint8_t ends[6];                                                   // this bucket's start + the next one's
  if (!rd.read(HEADER_BYTES + bucket * 3, ends, sizeof(ends))) return false;
  uint32_t start = le24(ends), end = le24(ends + 3);
  if (end <= start || end > numHashes) return false;
  uint32_t count = end - start;

  if (count <= maxRange) {
    if (!rd.read(PAYLOAD_OFS + start * SUFFIX_BYTES, rangeBuf, count * SUFFIX_BYTES)) return false;
    for (uint32_t i = 0; i < count; i++) {
      uint32_t v = le24(rangeBuf + i * SUFFIX_BYTES);
      if (v == suffix) return true;
      if (v > suffix) break;
    }
    return false;
  }

  uint32_t lo = start, hi = end;                                     // overfull bucket: binary search, [lo, hi)
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2;
    uint8_t b[SUFFIX_BYTES];
    if (!rd.read(PAYLOAD_OFS + mid * SUFFIX_BYTES, b, sizeof(b))) return false;
    uint32_t v = le24(b);
    if (v == suffix) return true;
    if (v < suffix) lo = mid + 1; else hi = mid;
  }
  return false;
}

}  // namespace bl
