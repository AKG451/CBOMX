#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace bin_cbom {

struct ArMember {
  std::string name;
  std::span<const uint8_t> data;
};

class ArParser {
 public:
  static bool is_ar(std::span<const uint8_t> data);
  static std::vector<ArMember> parse(std::span<const uint8_t> data, bool* complete = nullptr);
};

}  // namespace bin_cbom
