#include "bin_cbom/scanners/constant_scanner.hpp"
#include "bin_cbom/core/crypto_catalog.hpp"
#include "scanner_utils.hpp"

#include <cstring>

namespace bin_cbom {

void ConstantScanner::add_pattern(std::string algo_id, std::string label,
                                  std::vector<uint8_t> bytes, Confidence conf) {
  if (bytes.size() < 16) return;

  auto is_common_pair = [](uint8_t a, uint8_t b) {
    const uint16_t k = static_cast<uint16_t>(static_cast<unsigned>(a) |
                                             (static_cast<unsigned>(b) << 8U));
    return k == 0x0000U || k == 0x0001U || k == 0x0100U || k == 0xffffU;
  };

  size_t best_off = 0;
  int best_score = -1000000;
  for (size_t off = 0; off + 1 < bytes.size(); ++off) {
    const uint8_t a = bytes[off];
    const uint8_t b = bytes[off + 1];
    const uint16_t k = static_cast<uint16_t>(static_cast<unsigned>(a) |
                                             (static_cast<unsigned>(b) << 8U));
    int score = 0;
    if (is_common_pair(a, b)) {
      score = -1000;
    } else {
      if (a != 0x00U && b != 0x00U) score += 20;
      if (a != 0xffU && b != 0xffU) score += 20;
      if (a != b) score += 10;
      if (a == 0x20U || b == 0x20U || a == 0x30U || b == 0x30U) score -= 5;
      score -= static_cast<int>(buckets_[k].size()) * 4;
    }
    if (score > best_score) {
      best_score = score;
      best_off = off;
    }
  }

  const uint16_t key = static_cast<uint16_t>(static_cast<unsigned>(bytes[best_off]) |
                                           (static_cast<unsigned>(bytes[best_off + 1]) << 8U));
  const size_t idx = patterns_.size();
  buckets_[key].push_back(idx);
  patterns_.push_back({std::move(algo_id), std::move(label), std::move(bytes), best_off, conf});
}

void ConstantScanner::add_u32_pattern_both_endians(std::string algo_id, std::string label,
                                                   const std::vector<uint32_t>& words,
                                                   Confidence conf) {
  std::vector<uint8_t> le;
  std::vector<uint8_t> be;
  le.reserve(words.size() * 4);
  be.reserve(words.size() * 4);
  for (uint32_t w : words) {
    le.push_back(static_cast<uint8_t>(w & 0xffU));
    le.push_back(static_cast<uint8_t>((w >> 8) & 0xffU));
    le.push_back(static_cast<uint8_t>((w >> 16) & 0xffU));
    le.push_back(static_cast<uint8_t>((w >> 24) & 0xffU));

    be.push_back(static_cast<uint8_t>((w >> 24) & 0xffU));
    be.push_back(static_cast<uint8_t>((w >> 16) & 0xffU));
    be.push_back(static_cast<uint8_t>((w >> 8) & 0xffU));
    be.push_back(static_cast<uint8_t>(w & 0xffU));
  }
  add_pattern(algo_id, label + "-le", std::move(le), conf);
  add_pattern(algo_id, label + "-be", std::move(be), conf);
}

void ConstantScanner::add_u64_pattern_both_endians(std::string algo_id, std::string label,
                                                   const std::vector<uint64_t>& words,
                                                   Confidence conf) {
  std::vector<uint8_t> le;
  std::vector<uint8_t> be;
  le.reserve(words.size() * 8);
  be.reserve(words.size() * 8);
  for (uint64_t w : words) {
    for (int i = 0; i < 8; ++i) {
      le.push_back(static_cast<uint8_t>((w >> (i * 8)) & 0xffULL));
      be.push_back(static_cast<uint8_t>((w >> ((7 - i) * 8)) & 0xffULL));
    }
  }
  add_pattern(algo_id, label + "-le", std::move(le), conf);
  add_pattern(algo_id, label + "-be", std::move(be), conf);
}

void ConstantScanner::add_i16_pattern_both_endians(std::string algo_id, std::string label,
                                                   const std::vector<int16_t>& words,
                                                   Confidence conf) {
  std::vector<uint8_t> le;
  std::vector<uint8_t> be;
  le.reserve(words.size() * 2);
  be.reserve(words.size() * 2);
  for (int16_t s : words) {
    const uint16_t w = static_cast<uint16_t>(s);
    le.push_back(static_cast<uint8_t>(w & 0xffU));
    le.push_back(static_cast<uint8_t>((w >> 8) & 0xffU));
    be.push_back(static_cast<uint8_t>((w >> 8) & 0xffU));
    be.push_back(static_cast<uint8_t>(w & 0xffU));
  }
  add_pattern(algo_id, label + "-le", std::move(le), conf);
  add_pattern(algo_id, label + "-be", std::move(be), conf);
}

void ConstantScanner::add_i32_pattern_both_endians(std::string algo_id, std::string label,
                                                   const std::vector<int32_t>& words,
                                                   Confidence conf) {
  std::vector<uint32_t> unsigned_words;
  unsigned_words.reserve(words.size());
  for (int32_t w : words) unsigned_words.push_back(static_cast<uint32_t>(w));
  add_u32_pattern_both_endians(std::move(algo_id), std::move(label), unsigned_words, conf);
}

ConstantScanner::ConstantScanner() : buckets_(65536) {
  // 1. AES Forward S-box (first 32 bytes) & Inverse S-box (first 32 bytes)
  add_pattern("AES", "aes-sbox",
              {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
               0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
               0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
               0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0});
  add_pattern("AES", "aes-inv-sbox",
              {0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
               0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
               0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
               0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb});
  add_u32_pattern_both_endians(
      "AES", "aes-te0",
      {0xc66363a5U, 0xf87c7c84U, 0xee777799U, 0xf67b7b8dU,
       0xfff2f20dU, 0xd66b6bbdU, 0xde6f6fb1U, 0x91c5c554U});

  // 2. SHA-256 K256 round constants
  add_u32_pattern_both_endians(
      "SHA-256", "sha256-k256",
      {0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
       0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U});

  // 3. SHA-384 & SHA-512 initial hash values (H0..H7) & SHA-512 K512 round constants
  add_u64_pattern_both_endians(
      "SHA-384", "sha384-iv",
      {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
       0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
       0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
       0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL});
  add_u64_pattern_both_endians(
      "SHA-512", "sha512-iv",
      {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
       0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
       0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
       0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL});
  add_u64_pattern_both_endians(
      "SHA-512", "sha512-k512",
      {0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
       0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL});

  // 4. SHA-1 IV (5 words)
  add_u32_pattern_both_endians(
      "SHA-1", "sha1-iv",
      {0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U, 0xc3d2e1f0U});

  // 5. MD5 sine table T[0..7]
  add_u32_pattern_both_endians(
      "MD5", "md5-sine-table",
      {0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU,
       0xf57c0fafU, 0x4787c62aU, 0xa8304613U, 0xfd469501U});

  // 6. SHA-3 / Keccak-f[1600] round constants
  add_u64_pattern_both_endians(
      "SHA3-256", "keccak-rc",
      {0x0000000000000001ULL, 0x0000000000008082ULL,
       0x800000000000808aULL, 0x8000000080008000ULL});

  // 7. ChaCha20 / Salsa20 sigma & tau constants
  const std::string chacha_sigma = "expand 32-byte k";
  add_pattern("ChaCha20", "chacha-sigma-32",
              std::vector<uint8_t>(chacha_sigma.begin(), chacha_sigma.end()));
  const std::string chacha_tau = "expand 16-byte k";
  add_pattern("ChaCha20", "chacha-tau-16",
              std::vector<uint8_t>(chacha_tau.begin(), chacha_tau.end()));

  // 8. BLAKE2 SIGMA table rows 0..1
  add_pattern("BLAKE2b", "blake2-sigma",
              {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
               14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3});

  // 9. SM4 S-box & SM3 IV
  add_pattern("SM4", "sm4-sbox",
              {0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7,
               0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
               0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3,
               0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99});
  add_u32_pattern_both_endians(
      "SM3", "sm3-iv",
      {0x7380166fU, 0x4914b2b9U, 0x172442d7U, 0xda8a0600U,
       0xa96f30bcU, 0x163138aaU, 0xe38dee4dU, 0xb0fb0e4eU});

  // 10. Camellia SBOX1 & Blowfish Pi P-array
  add_pattern("Camellia-256", "camellia-sbox1",
              {112, 130, 44, 236, 179, 39, 192, 229,
               228, 133, 87, 53, 234, 12, 174, 65,
               35, 239, 107, 147, 69, 25, 165, 33,
               237, 14, 79, 78, 29, 101, 146, 189});
  add_u32_pattern_both_endians(
      "Blowfish", "blowfish-p-array",
      {0x243f6a88U, 0x85a308d3U, 0x13198a2eU, 0x03707344U,
       0xa4093822U, 0x299f31d0U, 0x082efa98U, 0xec4e6c89U});

  // 11. Ed25519 curve constant d & NIST P-256 prime & secp256k1 prime
  add_pattern("Ed25519", "ed25519-d-be",
              {0x52, 0x03, 0x6c, 0xee, 0x2b, 0x6f, 0xfe, 0x73,
               0x8c, 0xc7, 0x40, 0x79, 0x77, 0x79, 0xe8, 0x98,
               0x00, 0x70, 0x0a, 0x4d, 0x41, 0x41, 0xd8, 0xab,
               0x75, 0xeb, 0x4d, 0xca, 0x13, 0x59, 0x78, 0xa3});
  add_pattern("Ed25519", "ed25519-d-le",
              {0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75,
               0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
               0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c,
               0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52});
  add_pattern("ECDSA-P256", "p256-prime-be",
              {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
               0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff});
  add_pattern("ECDSA-P256", "p256-prime-le",
              {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
               0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff});
  add_pattern("ECDSA-secp256k1", "secp256k1-prime-be",
              {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f});
  add_pattern("ECDSA-secp256k1", "secp256k1-prime-le",
              {0x2f, 0xfc, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff});
  // NIST P-384 (secp384r1) prime: 2^384 - 2^128 - 2^96 + 2^32 - 1 (48 bytes)
  add_pattern("ECDSA-P384", "p384-prime-be",
              {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
               0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
               0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff});
  add_pattern("ECDSA-P384", "p384-prime-le",
              {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
               0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
               0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff});
  // NIST P-521 (secp521r1) prime: 2^521 - 1 (66 bytes)
  {
    std::vector<uint8_t> p521_be(66, 0xff);
    p521_be[0] = 0x01;
    add_pattern("ECDSA-P521", "p521-prime-be", std::move(p521_be));
    std::vector<uint8_t> p521_le(66, 0xff);
    p521_le[65] = 0x01;
    add_pattern("ECDSA-P521", "p521-prime-le", std::move(p521_le));
  }

  // 12. Post-Quantum Cryptography: ML-KEM (FIPS 203, q=3329) & ML-DSA (FIPS 204, q=8380417) NTT zetas
  add_i16_pattern_both_endians(
      "ML-KEM", "ml-kem-ntt-zetas-mont",
      {-1044, -758, -359, -1517, 1493, 1422, 287, 202,
       -171, 622, 1577, 182, 962, -1202, -1474, 1468});
  add_i16_pattern_both_endians(
      "ML-KEM", "ml-kem-ntt-zetas-std",
      {1, 1729, 2580, 3289, 2642, 630, 1897, 848,
       1062, 1919, 193, 797, 2786, 3260, 569, 1746});
  add_i32_pattern_both_endians(
      "ML-DSA", "ml-dsa-ntt-zetas-mont",
      {25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347});
  // FIPS 204 standard-domain NTT zetas (q = 8380417, k = 1..7 matches both [0..7] and [1..8])
  add_u32_pattern_both_endians(
      "ML-DSA", "ml-dsa-ntt-zetas-std",
      {4808194U, 3765607U, 3761513U, 5178923U, 5496691U, 5234739U, 5178987U});
  add_i32_pattern_both_endians(
      "ML-DSA", "ml-dsa-ntt-zetas-std-signed",
      {-3572223, 3765607, 3761513, -3201494, -2883726, -3145678, -3201430});
}

std::vector<CryptoFinding> ConstantScanner::scan(std::span<const uint8_t> data,
                                                 const ParsedBinary* binary,
                                                 std::string_view location) const {
  std::vector<CryptoFinding> findings;
  if (data.size() < 16) return findings;

  const auto& catalog = CryptoCatalog::instance();
  const std::string loc = !location.empty() ? std::string(location)
                                            : (binary != nullptr ? binary->path : "");
  std::vector<uint8_t> matched(patterns_.size(), 0);

  const uint8_t* ptr = data.data();
  const size_t n = data.size();

  for (size_t i = 0; i + 2 <= n; ++i) {
    const uint16_t key = static_cast<uint16_t>(static_cast<unsigned>(ptr[i]) |
                                             (static_cast<unsigned>(ptr[i + 1]) << 8U));
    const auto& bucket = buckets_[key];
    if (bucket.empty()) continue;

    for (size_t pidx : bucket) {
      if (matched[pidx]) continue;
      const auto& pat = patterns_[pidx];
      if (i < pat.anchor_offset) continue;
      const size_t start = i - pat.anchor_offset;
      if (start + pat.bytes.size() > n) continue;
      if (std::memcmp(ptr + start, pat.bytes.data(), pat.bytes.size()) == 0) {
        matched[pidx] = 1;

        const auto algo = catalog.find_by_id(pat.algo_id);
        CryptoFinding f;
        f.asset_id = pat.algo_id;
        f.asset_type = CryptoAssetType::Algorithm;
        f.name = algo.has_value() ? algo->name : pat.algo_id;
        f.oid = algo.has_value() ? algo->primary_oid : "";
        f.confidence = pat.confidence;
        f.occurrence.location = loc;
        f.occurrence.section = detail::find_section_for_offset(binary, start);
        f.occurrence.offset = start;
        f.occurrence.method = DetectionMethod::CryptoConstant;
        f.occurrence.confidence = pat.confidence;
        f.occurrence.context = "matched constant table '" + pat.label + "'";
        findings.push_back(std::move(f));
      }
    }
  }

  return findings;
}

}  // namespace bin_cbom
