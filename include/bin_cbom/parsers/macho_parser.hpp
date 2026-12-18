#pragma once

#include "bin_cbom/core/types.hpp"

#include <span>
#include <string_view>
#include <vector>

namespace bin_cbom {

class MachoParser {
 public:
  static bool is_macho_thin(std::span<const uint8_t> data);
  static bool is_macho_fat(std::span<const uint8_t> data);
  static bool is_macho(std::span<const uint8_t> data);

  static std::vector<ParsedBinary> parse(std::span<const uint8_t> data,
                                         std::string_view virtual_path);
};

}  // namespace bin_cbom
