#include "bin_cbom/core/uuid.hpp"
#include "bin_cbom/core/sha256.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <random>
#include <sstream>

namespace bin_cbom {

namespace {

std::string format_uuid(const std::array<uint8_t, 16>& b) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (size_t i = 0; i < 16; ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) oss << '-';
    oss << std::setw(2) << static_cast<unsigned>(b[i]);
  }
  return oss.str();
}

}  // namespace

std::string generate_uuid_v4() {
  std::random_device rd;
  std::array<uint8_t, 16> bytes{};
  for (size_t i = 0; i < 16; i += 4) {
    const uint32_t r = rd();
    bytes[i] = static_cast<uint8_t>((r >> 24) & 0xffU);
    bytes[i + 1] = static_cast<uint8_t>((r >> 16) & 0xffU);
    bytes[i + 2] = static_cast<uint8_t>((r >> 8) & 0xffU);
    bytes[i + 3] = static_cast<uint8_t>(r & 0xffU);
  }
  bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0fU) | 0x40U);  // Version 4
  bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3fU) | 0x80U);  // Variant 1
  return format_uuid(bytes);
}

std::string generate_deterministic_uuid(std::string_view namespace_tag, std::string_view name) {
  Sha256 hasher;
  hasher.update(reinterpret_cast<const uint8_t*>(namespace_tag.data()), namespace_tag.size());
  const uint8_t sep = ':';
  hasher.update(&sep, 1);
  hasher.update(reinterpret_cast<const uint8_t*>(name.data()), name.size());
  const auto digest = hasher.finalize();

  std::array<uint8_t, 16> bytes{};
  for (size_t i = 0; i < 16; ++i) {
    bytes[i] = digest[i];
  }
  bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0fU) | 0x50U);  // Version 5 style deterministic
  bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3fU) | 0x80U);  // Variant 1
  return format_uuid(bytes);
}

std::string current_iso8601_utc() {
  const auto now = std::chrono::system_clock::now();
  const auto time_t_now = std::chrono::system_clock::to_time_t(now);
  std::tm utc_tm{};
#ifdef _WIN32
  gmtime_s(&utc_tm, &time_t_now);
#else
  gmtime_r(&time_t_now, &utc_tm);
#endif
  std::ostringstream oss;
  oss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
  return oss.str();
}

}  // namespace bin_cbom
