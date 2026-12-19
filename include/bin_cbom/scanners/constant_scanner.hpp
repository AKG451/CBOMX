#pragma once

#include "bin_cbom/core/types.hpp"

#include <span>
#include <string>
#include <vector>

namespace bin_cbom {

class ConstantScanner {
 public:
  ConstantScanner();

  /**
   * Scans raw binary bytes for known cryptographic constants (S-boxes, round constants,
   * IVs, elliptic curve primes/constants, ML-KEM & ML-DSA NTT zeta tables).
   */
  std::vector<CryptoFinding> scan(std::span<const uint8_t> data,
                                  const ParsedBinary* binary = nullptr,
                                  std::string_view location = "") const;

 private:
  struct ConstantPattern {
    std::string algo_id;
    std::string label;  // e.g., "aes-sbox", "sha256-k256", "ml-kem-ntt-zetas"
    std::vector<uint8_t> bytes;
    size_t anchor_offset = 0;
    Confidence confidence = Confidence::High;
  };

  void add_pattern(std::string algo_id, std::string label, std::vector<uint8_t> bytes,
                   Confidence conf = Confidence::High);
  void add_u32_pattern_both_endians(std::string algo_id, std::string label,
                                    const std::vector<uint32_t>& words,
                                    Confidence conf = Confidence::High);
  void add_u64_pattern_both_endians(std::string algo_id, std::string label,
                                    const std::vector<uint64_t>& words,
                                    Confidence conf = Confidence::High);
  void add_i16_pattern_both_endians(std::string algo_id, std::string label,
                                    const std::vector<int16_t>& words,
                                    Confidence conf = Confidence::High);
  void add_i32_pattern_both_endians(std::string algo_id, std::string label,
                                    const std::vector<int32_t>& words,
                                    Confidence conf = Confidence::High);

  std::vector<ConstantPattern> patterns_;
  std::vector<std::vector<size_t>> buckets_;  // 65536 buckets indexed by first 2 bytes
};

}  // namespace bin_cbom
