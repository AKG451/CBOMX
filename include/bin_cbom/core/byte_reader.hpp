#pragma once

#include "bin_cbom/core/types.hpp"

#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace bin_cbom {

/**
 * Bounds-checked, endian-aware zero-copy reader over a byte span.
 */
class ByteReader {
 public:
  explicit ByteReader(std::span<const uint8_t> data, Endianness endian = Endianness::Little)
      : data_(data), endian_(endian) {}

  void set_endian(Endianness endian) noexcept { endian_ = endian; }
  Endianness endian() const noexcept { return endian_; }

  size_t size() const noexcept { return data_.size(); }
  const uint8_t* raw_data() const noexcept { return data_.data(); }
  std::span<const uint8_t> span() const noexcept { return data_; }

  bool in_bounds(size_t offset, size_t len) const noexcept {
    return offset <= data_.size() && len <= (data_.size() - offset);
  }

  std::optional<std::span<const uint8_t>> slice(size_t offset, size_t len) const noexcept {
    if (!in_bounds(offset, len)) {
      return std::nullopt;
    }
    return data_.subspan(offset, len);
  }

  std::optional<uint8_t> read_u8(size_t offset) const noexcept {
    if (!in_bounds(offset, 1)) return std::nullopt;
    return data_[offset];
  }

  std::optional<uint16_t> read_u16(size_t offset) const noexcept {
    if (!in_bounds(offset, 2)) return std::nullopt;
    if (endian_ == Endianness::Big) {
      return static_cast<uint16_t>((static_cast<uint16_t>(data_[offset]) << 8) |
                                   static_cast<uint16_t>(data_[offset + 1]));
    }
    return static_cast<uint16_t>(static_cast<uint16_t>(data_[offset]) |
                                 (static_cast<uint16_t>(data_[offset + 1]) << 8));
  }

  std::optional<uint32_t> read_u32(size_t offset) const noexcept {
    if (!in_bounds(offset, 4)) return std::nullopt;
    if (endian_ == Endianness::Big) {
      return (static_cast<uint32_t>(data_[offset]) << 24) |
             (static_cast<uint32_t>(data_[offset + 1]) << 16) |
             (static_cast<uint32_t>(data_[offset + 2]) << 8) |
             static_cast<uint32_t>(data_[offset + 3]);
    }
    return static_cast<uint32_t>(data_[offset]) |
           (static_cast<uint32_t>(data_[offset + 1]) << 8) |
           (static_cast<uint32_t>(data_[offset + 2]) << 16) |
           (static_cast<uint32_t>(data_[offset + 3]) << 24);
  }

  std::optional<uint64_t> read_u64(size_t offset) const noexcept {
    if (!in_bounds(offset, 8)) return std::nullopt;
    if (endian_ == Endianness::Big) {
      return (static_cast<uint64_t>(data_[offset]) << 56) |
             (static_cast<uint64_t>(data_[offset + 1]) << 48) |
             (static_cast<uint64_t>(data_[offset + 2]) << 40) |
             (static_cast<uint64_t>(data_[offset + 3]) << 32) |
             (static_cast<uint64_t>(data_[offset + 4]) << 24) |
             (static_cast<uint64_t>(data_[offset + 5]) << 16) |
             (static_cast<uint64_t>(data_[offset + 6]) << 8) |
             static_cast<uint64_t>(data_[offset + 7]);
    }
    return static_cast<uint64_t>(data_[offset]) |
           (static_cast<uint64_t>(data_[offset + 1]) << 8) |
           (static_cast<uint64_t>(data_[offset + 2]) << 16) |
           (static_cast<uint64_t>(data_[offset + 3]) << 24) |
           (static_cast<uint64_t>(data_[offset + 4]) << 32) |
           (static_cast<uint64_t>(data_[offset + 5]) << 40) |
           (static_cast<uint64_t>(data_[offset + 6]) << 48) |
           (static_cast<uint64_t>(data_[offset + 7]) << 56);
  }

  std::optional<uint16_t> read_u16_le(size_t offset) const noexcept {
    if (!in_bounds(offset, 2)) return std::nullopt;
    return static_cast<uint16_t>(static_cast<uint16_t>(data_[offset]) |
                                 (static_cast<uint16_t>(data_[offset + 1]) << 8));
  }

  std::optional<uint32_t> read_u32_le(size_t offset) const noexcept {
    if (!in_bounds(offset, 4)) return std::nullopt;
    return static_cast<uint32_t>(data_[offset]) |
           (static_cast<uint32_t>(data_[offset + 1]) << 8) |
           (static_cast<uint32_t>(data_[offset + 2]) << 16) |
           (static_cast<uint32_t>(data_[offset + 3]) << 24);
  }

  std::optional<uint32_t> read_u32_be(size_t offset) const noexcept {
    if (!in_bounds(offset, 4)) return std::nullopt;
    return (static_cast<uint32_t>(data_[offset]) << 24) |
           (static_cast<uint32_t>(data_[offset + 1]) << 16) |
           (static_cast<uint32_t>(data_[offset + 2]) << 8) |
           static_cast<uint32_t>(data_[offset + 3]);
  }

  /**
   * Reads a null-terminated C string starting at offset, capped at max_len bytes.
   */
  std::string read_cstr(size_t offset, size_t max_len = 4096) const {
    if (offset >= data_.size()) return {};
    const size_t avail = data_.size() - offset;
    const size_t limit = avail < max_len ? avail : max_len;
    size_t len = 0;
    while (len < limit && data_[offset + len] != 0) {
      ++len;
    }
    return std::string(reinterpret_cast<const char*>(data_.data() + offset), len);
  }

  /**
   * Reads fixed-length ASCII string, trimming trailing NUL bytes.
   */
  std::string read_fixed_str(size_t offset, size_t len) const {
    if (!in_bounds(offset, len)) return {};
    size_t actual = 0;
    while (actual < len && data_[offset + actual] != 0) {
      ++actual;
    }
    return std::string(reinterpret_cast<const char*>(data_.data() + offset), actual);
  }

 private:
  std::span<const uint8_t> data_;
  Endianness endian_;
};

}  // namespace bin_cbom
