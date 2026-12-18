#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace bin_cbom {

/**
 * Self-contained SHA-256 implementation (FIPS 180-4) requiring no external crypto runtime.
 */
class Sha256 {
 public:
  Sha256();
  void update(std::span<const uint8_t> data);
  void update(const uint8_t* data, size_t len);
  std::array<uint8_t, 32> finalize();

  static std::array<uint8_t, 32> digest(std::span<const uint8_t> data);
  static std::string hex_digest(std::span<const uint8_t> data);
  static std::string to_hex(const std::array<uint8_t, 32>& hash);

 private:
  void transform(const uint8_t block[64]);

  uint32_t state_[8];
  uint64_t bitlen_ = 0;
  uint8_t buffer_[64]{};
  size_t buffer_len_ = 0;
};

}  // namespace bin_cbom
