#pragma once

#include "bin_cbom/core/types.hpp"

#include <optional>
#include <span>
#include <string_view>

namespace bin_cbom {

class PeParser {
 public:
  static bool is_pe(std::span<const uint8_t> data);
  static std::optional<ParsedBinary> parse(std::span<const uint8_t> data,
                                           std::string_view virtual_path);
};

}  // namespace bin_cbom
