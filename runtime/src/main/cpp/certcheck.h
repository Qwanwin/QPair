//
// Created by Qwanwin
//

#pragma once
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace qpaircert {

inline uint32_t u32(const unsigned char* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
inline uint64_t u64(const unsigned char* p) {
  return (uint64_t)u32(p) | ((uint64_t)u32(p + 4) << 32);
}


struct Slice {
  const unsigned char* p;
  size_t n;
  size_t i = 0;
  bool next(Slice& out) {
    if (i + 4 > n) return false;
    uint32_t len = u32(p + i);
    i += 4;
    if (len > n - i) return false;
    out = Slice{p + i, len, 0};
    i += len;
    return true;
  }
  bool done() const { return i >= n; }
};


inline std::vector<unsigned char> firstCertFromSignerBlock(
    const unsigned char* p, size_t n) {
  Slice signers{p, n, 0};
  Slice signer;
  if (!signers.next(signer)) return {};
  if (!signers.done()) return {};


  if (signer.n >= 4 && u32(signer.p) == signer.n - 4) {
    Slice inner;
    if (!signer.next(inner)) return {};
    signer = inner;
  }
  Slice signedData;
  if (!signer.next(signedData)) return {};
  Slice digests, certs;
  if (!signedData.next(digests)) return {};
  if (!signedData.next(certs)) return {};
  Slice cert;
  if (!certs.next(cert)) return {};
  if (cert.n < 64 || cert.n > 65536) return {};
  return std::vector<unsigned char>(cert.p, cert.p + cert.n);
}


inline std::vector<unsigned char> signerCertDer(const char* path) {
  FILE* f = fopen(path, "rb");
  if (!f) return {};
  std::vector<unsigned char> result;
  do {
    if (fseek(f, 0, SEEK_END) != 0) break;
    long fileSize = ftell(f);
    if (fileSize < 22) break;

    long tailLen = fileSize < 65557 ? fileSize : 65557;
    std::vector<unsigned char> tail((size_t)tailLen);
    if (fseek(f, fileSize - tailLen, SEEK_SET) != 0) break;
    if (fread(tail.data(), 1, (size_t)tailLen, f) != (size_t)tailLen) break;
    long eocd = -1;
    for (long i = tailLen - 22; i >= 0; i--) {
      if (u32(tail.data() + i) == 0x06054b50u) {
        uint16_t commentLen =
            (uint16_t)(tail[i + 20] | (tail[i + 21] << 8));
        if (i + 22 + commentLen == tailLen) { eocd = i; break; }
      }
    }
    if (eocd < 0) break;
    uint32_t cdOffset = u32(tail.data() + eocd + 16);
    if (cdOffset < 32 || cdOffset > (uint32_t)fileSize) break;

    unsigned char footer[24];
    if (fseek(f, (long)cdOffset - 24, SEEK_SET) != 0) break;
    if (fread(footer, 1, 24, f) != 24) break;
    if (memcmp(footer + 8, "APK Sig Block 42", 16) != 0) break;
    uint64_t blockSize = u64(footer);
    if (blockSize < 24 || blockSize > 16u * 1024 * 1024) break;
    if (blockSize + 8 > cdOffset) break;
    long blockStart = (long)cdOffset - (long)(blockSize + 8);
    std::vector<unsigned char> block((size_t)blockSize + 8);
    if (fseek(f, blockStart, SEEK_SET) != 0) break;
    if (fread(block.data(), 1, block.size(), f) != block.size()) break;
    if (u64(block.data()) != blockSize) break;

    size_t pos = 8;
    size_t pairsEnd = block.size() - 24;
    const unsigned char* v2 = nullptr; size_t v2n = 0;
    const unsigned char* v3 = nullptr; size_t v3n = 0;
    const unsigned char* v31 = nullptr; size_t v31n = 0;
    bool ok = true;
    while (pos < pairsEnd) {
      if (pos + 12 > pairsEnd) { ok = false; break; }
      uint64_t pairLen = u64(block.data() + pos);
      if (pairLen < 4 || pairLen > pairsEnd - pos - 8) { ok = false; break; }
      uint32_t id = u32(block.data() + pos + 8);
      const unsigned char* value = block.data() + pos + 12;
      size_t valueLen = (size_t)pairLen - 4;
      if (id == 0x7109871au) { v2 = value; v2n = valueLen; }
      else if (id == 0xf05368c0u) { v3 = value; v3n = valueLen; }
      else if (id == 0x1b93ad61u) { v31 = value; v31n = valueLen; }
      pos += 8 + (size_t)pairLen;
    }
    if (!ok || pos != pairsEnd) break;
    if (v3) result = firstCertFromSignerBlock(v3, v3n);
    if (result.empty() && v31) result = firstCertFromSignerBlock(v31, v31n);
    if (result.empty() && v2) result = firstCertFromSignerBlock(v2, v2n);
  } while (false);
  fclose(f);
  return result;
}

}
